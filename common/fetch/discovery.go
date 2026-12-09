package fetch

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
)

var ErrDiscovery = errors.New("DISCOVERY_INVALID")

// DiscoveryCandidate represents an untrusted discovery hint obtained via Tier 3
// (e.g. DNS TXT record). Any metadata fetched from a mirror MUST still pass
// Ed25519 verification against the pinned root/delegation before acceptance.
type DiscoveryCandidate struct {
	Kind   string `json:"kind"` // "mirror" | "emergency_code"
	URL    string `json:"url,omitempty"`
	Code   string `json:"code,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// ParseDiscoveryTXT parses Tier 3 DNS TXT discovery records of the form:
//
//	v=netode1;mirror=https://mirror.example.org/metadata/bootstrap.json;sha256=<optional-64-hex>
//	v=netode1;code=NTD-...
//
// Rejects HTTP, private IPs, localhost/.local/.onion domains, and caps results at 8.
func ParseDiscoveryTXT(records []string) ([]DiscoveryCandidate, error) {
	candidates := make([]DiscoveryCandidate, 0, len(records))
	seen := make(map[string]bool)
	for _, rec := range records {
		rec = strings.TrimSpace(rec)
		if rec == "" || len(rec) > 4096 || !strings.HasPrefix(rec, "v=netode1;") {
			continue
		}
		kv := map[string]string{}
		valid := true
		for _, part := range strings.Split(rec, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				valid = false
				break
			}
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			if _, dup := kv[k]; dup {
				valid = false
				break
			}
			kv[k] = v
		}
		if !valid || kv["v"] != "netode1" {
			continue
		}
		if code := kv["code"]; code != "" && strings.HasPrefix(code, trust.EmergencyCodePrefix) {
			if seen["code:"+code] {
				continue
			}
			seen["code:"+code] = true
			candidates = append(candidates, DiscoveryCandidate{Kind: "emergency_code", Code: code})
		} else if mirror := kv["mirror"]; mirror != "" {
			if !validMirrorURL(mirror) {
				continue
			}
			sha := strings.ToLower(kv["sha256"])
			if sha != "" {
				if len(sha) != 64 {
					continue
				}
				if _, err := hex.DecodeString(sha); err != nil {
					continue
				}
			}
			if seen["mirror:"+mirror] {
				continue
			}
			seen["mirror:"+mirror] = true
			candidates = append(candidates, DiscoveryCandidate{Kind: "mirror", URL: mirror, SHA256: sha})
		}
		if len(candidates) >= 8 {
			break
		}
	}
	if len(candidates) == 0 {
		return nil, ErrDiscovery
	}
	return candidates, nil
}

func validMirrorURL(raw string) bool {
	if len(raw) > 512 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if !publicDNSName(host) {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	return true
}

// DiscoverViaTXT queries DNS TXT records using the caller-supplied protected resolver
// (never hardcoded open udp://1.1.1.1:53) and parses valid Tier 3 discovery candidates.
func DiscoverViaTXT(ctx context.Context, domain string, lookupTXT func(context.Context, string) ([]string, error)) ([]DiscoveryCandidate, error) {
	if lookupTXT == nil || !publicDNSName(strings.ToLower(strings.TrimSpace(domain))) {
		return nil, ErrDiscovery
	}
	records, err := lookupTXT(ctx, strings.ToLower(strings.TrimSpace(domain)))
	if err != nil {
		return nil, err
	}
	return ParseDiscoveryTXT(records)
}

// VerifyMirrorBootstrap cryptographically verifies a DSSE-signed bootstrap manifest
// retrieved from an untrusted Tier 3 mirror against the pinned Root and active Delegation.
func VerifyMirrorBootstrap(raw []byte, delegation trust.Delegation, now time.Time) (Manifest, error) {
	if now.IsZero() || delegation.APIIdentityDigest == "" {
		return Manifest{}, ErrPolicy
	}
	var w struct {
		Signatures []struct {
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	}
	if json.Unmarshal(raw, &w) != nil || len(w.Signatures) != 1 {
		return Manifest{}, ErrPolicy
	}
	for _, rev := range delegation.Revoked {
		if rev == w.Signatures[0].KeyID {
			return Manifest{}, trust.ErrTrust
		}
	}
	auth, err := delegation.Authority(w.Signatures[0].KeyID, envelope.Bootstrap)
	if err != nil {
		return Manifest{}, err
	}
	obj, err := envelope.Verify(raw, auth, envelope.Scope{}, now)
	if err != nil {
		return Manifest{}, err
	}
	manifest, err := DecodeManifest(obj)
	if err != nil {
		return Manifest{}, err
	}
	digest, err := IdentityDigest(manifest)
	if err != nil || digest != delegation.APIIdentityDigest {
		return Manifest{}, trust.ErrTrust
	}
	return manifest, nil
}
