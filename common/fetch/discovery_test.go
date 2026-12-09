package fetch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
)

func TestTier3DiscoveryTXTAndMirrorVerification(t *testing.T) {
	records := []string{
		"v=spf1 include:_spf.example.com ~all",
		"v=netode1;mirror=http://insecure.example.com/bootstrap.json",
		"v=netode1;mirror=https://127.0.0.1/bootstrap.json",
		"v=netode1;mirror=https://mirror.netode.example/meta/bootstrap.json;sha256=" + strings.Repeat("a", 64),
		"v=netode1;code=NTD-SAMPLECODE",
	}
	cands, err := DiscoverViaTXT(context.Background(), "discovery.netode.example", func(ctx context.Context, domain string) ([]string, error) {
		return records, nil
	})
	if err != nil {
		t.Fatalf("DiscoverViaTXT failed: %v", err)
	}
	if len(cands) != 2 || cands[0].Kind != "mirror" || cands[1].Kind != "emergency_code" {
		t.Fatalf("unexpected candidates: %+v", cands)
	}

	// Verify signed bootstrap from mirror passes, tampered identity fails.
	now := time.Unix(1800000000, 0)
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{41}, 32))
	enc := base64.RawURLEncoding.EncodeToString
	manifest := Manifest{
		V: 1,
		Edges: []Edge{{
			ID:         "edge-mirror",
			ServerName: "edge.netode.example",
			Addresses:  []string{"192.0.2.88"},
			Pins:       []string{enc(bytes.Repeat([]byte{9}, 32))},
		}},
	}
	digest, err := IdentityDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	del := trust.Delegation{
		V:                 1,
		Type:              "delegation",
		Version:           1,
		RootVersion:       1,
		IssuedAt:          now.Unix() - 60,
		ExpiresAt:         now.Unix() + 86400,
		APIIdentityDigest: digest,
		Roles: []trust.Role{{
			KeyID:       "boot-m",
			Kind:        envelope.Bootstrap,
			Epoch:       1,
			MaxSequence: 10,
			PublicKey:   enc(priv.Public().(ed25519.PublicKey)),
			NotBefore:   now.Unix() - 60,
			NotAfter:    now.Unix() + 86400,
		}},
		Revoked: []string{},
	}
	payload, _ := json.Marshal(map[string]any{
		"v": 1, "type": "bootstrap", "kid": "boot-m", "alg": "Ed25519",
		"epoch": 1, "seq": 1, "issued_at": now.Unix() - 10, "expires_at": now.Unix() + 3600,
		"scope": envelope.Scope{}, "data": manifest,
	})
	const pt = "application/vnd.netode.bootstrap.v1+json"
	sig := ed25519.Sign(priv, envelope.PAE(pt, payload))
	dsse, _ := json.Marshal(map[string]any{
		"payloadType": pt,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"keyid": "boot-m", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})

	verified, err := VerifyMirrorBootstrap(dsse, del, now)
	if err != nil || len(verified.Edges) != 1 || verified.Edges[0].ID != "edge-mirror" {
		t.Fatalf("VerifyMirrorBootstrap failed: %+v err=%v", verified, err)
	}
	del.APIIdentityDigest = enc(bytes.Repeat([]byte{1}, 32))
	if _, err := VerifyMirrorBootstrap(dsse, del, now); err == nil {
		t.Fatal("accepted mirror bootstrap with mismatched APIIdentityDigest")
	}
}
