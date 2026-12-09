package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"netode.local/netcore/common/envelope"
)

const (
	EmergencyCodePrefix  = "NTD-"
	EmergencyPayloadType = "application/vnd.netode.emergency.v1+json"
	MaxEmergencyCodeLen  = 8192
)

var (
	ErrEmergencyInvalid   = errors.New("EMERGENCY_CODE_INVALID")
	ErrEmergencyExpired   = errors.New("EMERGENCY_CODE_EXPIRED")
	ErrEmergencySignature = errors.New("EMERGENCY_CODE_SIGNATURE_FAILED")
)

type EmergencyEdge struct {
	ID         string   `json:"id"`
	ServerName string   `json:"server_name"`
	Addresses  []string `json:"addresses"`
	Pins       []string `json:"pins"`
}

type EmergencyPayload struct {
	V         int             `json:"v"`
	KeyID     string          `json:"kid"`
	Epoch     uint64          `json:"epoch"`
	Sequence  uint64          `json:"seq"`
	IssuedAt  int64           `json:"issued_at"`
	ExpiresAt int64           `json:"expires_at"`
	Edges     []EmergencyEdge `json:"edges"`
}

type emergencyWire struct {
	Payload    string            `json:"p"`
	Signatures []emergencySigRec `json:"s"`
}

type emergencySigRec struct {
	KeyID string `json:"k"`
	Sig   string `json:"g"`
}

// EncodeEmergencyCode encodes and signs a compact Tier 4 emergency code ("NTD-...").
func EncodeEmergencyCode(payload EmergencyPayload, keyIDs []string, keys []ed25519.PrivateKey) (string, error) {
	if len(keyIDs) == 0 || len(keyIDs) != len(keys) {
		return "", ErrEmergencyInvalid
	}
	if err := validateEmergencyPayload(payload); err != nil {
		return "", err
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return "", ErrEmergencyInvalid
	}
	msg := envelope.PAE(EmergencyPayloadType, rawPayload)
	sigs := make([]emergencySigRec, 0, len(keys))
	for i, priv := range keys {
		sig := ed25519.Sign(priv, msg)
		sigs = append(sigs, emergencySigRec{
			KeyID: keyIDs[i],
			Sig:   base64.RawURLEncoding.EncodeToString(sig),
		})
	}
	wireBytes, err := json.Marshal(emergencyWire{
		Payload:    base64.RawURLEncoding.EncodeToString(rawPayload),
		Signatures: sigs,
	})
	if err != nil {
		return "", ErrEmergencyInvalid
	}
	return EmergencyCodePrefix + base64.RawURLEncoding.EncodeToString(wireBytes), nil
}

// VerifyEmergencyCode decodes and verifies a Tier 4 compact emergency code ("NTD-...")
// against the pinned Root and optional current Delegation without weakening HWM checkpoints.
func VerifyEmergencyCode(code string, root Root, delegation *Delegation, now time.Time) (EmergencyPayload, error) {
	if now.IsZero() || root.Validate() != nil {
		return EmergencyPayload{}, ErrEmergencySignature
	}
	trimmed := strings.TrimSpace(code)
	if len(trimmed) == 0 || len(trimmed) > MaxEmergencyCodeLen || !strings.HasPrefix(trimmed, EmergencyCodePrefix) {
		return EmergencyPayload{}, ErrEmergencyInvalid
	}
	// Strip whitespace inside pasted/formatted codes while keeping base64url chars intact.
	body := strings.TrimPrefix(trimmed, EmergencyCodePrefix)
	body = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, body)
	if body == "" {
		return EmergencyPayload{}, ErrEmergencyInvalid
	}
	wireBytes, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil {
		return EmergencyPayload{}, ErrEmergencyInvalid
	}
	var w emergencyWire
	if envelope.ExactMembers(wireBytes, "p", "s") != nil || envelope.DecodeStrict(wireBytes, &w) != nil || len(w.Signatures) < 1 || len(w.Signatures) > 8 {
		return EmergencyPayload{}, ErrEmergencyInvalid
	}
	rawPayload, err := base64.RawURLEncoding.Strict().DecodeString(w.Payload)
	if err != nil || len(rawPayload) == 0 || len(rawPayload) > envelope.MaxPayloadBytes {
		return EmergencyPayload{}, ErrEmergencyInvalid
	}
	var payload EmergencyPayload
	if envelope.ExactMembers(rawPayload, "v", "kid", "epoch", "seq", "issued_at", "expires_at", "edges") != nil ||
		envelope.DecodeStrict(rawPayload, &payload) != nil {
		return EmergencyPayload{}, ErrEmergencyInvalid
	}
	if err := validateEmergencyPayload(payload); err != nil {
		return EmergencyPayload{}, err
	}

	// Verify Ed25519 signature(s): accept either root threshold signatures OR a valid
	// non-revoked delegated bootstrap/emergency role key from the active delegation.
	msg := envelope.PAE(EmergencyPayloadType, rawPayload)
	if !verifyEmergencySignatures(w.Signatures, msg, root, delegation, now) {
		return EmergencyPayload{}, ErrEmergencySignature
	}

	// Enforce freshness/expiry after cryptographic authentication.
	nowUnix := now.Unix()
	if nowUnix >= payload.ExpiresAt || payload.IssuedAt > nowUnix {
		return EmergencyPayload{}, ErrEmergencyExpired
	}
	return payload, nil
}

func verifyEmergencySignatures(sigs []emergencySigRec, msg []byte, root Root, delegation *Delegation, now time.Time) bool {
	seen := make(map[string]bool, len(sigs))
	rootKeys := make(map[string]ed25519.PublicKey, len(root.Keys))
	for _, k := range root.Keys {
		if pub, err := public(k.PublicKey); err == nil {
			rootKeys[k.ID] = pub
		}
	}

	revoked := make(map[string]bool)
	delegatedKeys := make(map[string]Role)
	if delegation != nil {
		for _, id := range delegation.Revoked {
			revoked[id] = true
		}
		for _, r := range delegation.Roles {
			if (r.Kind == envelope.Bootstrap || r.Kind == "emergency") && !revoked[r.KeyID] {
				delegatedKeys[r.KeyID] = r
			}
		}
	}

	rootMatches := 0
	delegatedMatch := false
	nowUnix := now.Unix()
	for _, rec := range sigs {
		if !identifier(rec.KeyID) || seen[rec.KeyID] {
			return false
		}
		seen[rec.KeyID] = true
		sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(rec.Sig)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return false
		}
		if rk, ok := rootKeys[rec.KeyID]; ok && ed25519.Verify(rk, msg, sigBytes) {
			rootMatches++
			continue
		}
		if role, ok := delegatedKeys[rec.KeyID]; ok {
			if nowUnix >= role.NotBefore && nowUnix < role.NotAfter {
				if pub, err := public(role.PublicKey); err == nil && ed25519.Verify(pub, msg, sigBytes) {
					delegatedMatch = true
				}
			}
		}
	}
	return rootMatches >= root.Threshold || delegatedMatch
}

func validateEmergencyPayload(p EmergencyPayload) error {
	if p.V != 1 || !identifier(p.KeyID) || p.Epoch == 0 || p.Epoch > envelope.MaxSequence ||
		p.Sequence == 0 || p.Sequence > envelope.MaxSequence ||
		p.IssuedAt <= 0 || p.ExpiresAt <= p.IssuedAt || p.ExpiresAt > 253402300799 ||
		len(p.Edges) < 1 || len(p.Edges) > 8 {
		return ErrEmergencyInvalid
	}
	seenIDs := make(map[string]bool, len(p.Edges))
	for _, e := range p.Edges {
		if len(e.ID) < 1 || len(e.ID) > 64 || !identifier(e.ID) || seenIDs[e.ID] {
			return ErrEmergencyInvalid
		}
		seenIDs[e.ID] = true
		if !validEmergencyHostname(e.ServerName) || len(e.Addresses) < 1 || len(e.Addresses) > 4 || len(e.Pins) < 1 || len(e.Pins) > 4 {
			return ErrEmergencyInvalid
		}
		for _, ipStr := range e.Addresses {
			if !isPublicIPv4Or6(ipStr) {
				return ErrEmergencyInvalid
			}
		}
		for _, pin := range e.Pins {
			raw, err := base64.RawURLEncoding.Strict().DecodeString(pin)
			if err != nil || len(raw) != 32 {
				return ErrEmergencyInvalid
			}
		}
	}
	return nil
}

func validEmergencyHostname(name string) bool {
	if name != strings.ToLower(name) || len(name) < 3 || len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".lan", ".home", ".onion"} {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func isPublicIPv4Or6(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"} {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}
