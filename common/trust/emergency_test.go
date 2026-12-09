package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"netode.local/netcore/common/envelope"
)

func TestEmergencyCodeSignVerifyAndRejections(t *testing.T) {
	now := time.Unix(1800000000, 0)
	k1 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32))
	k2 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, 32))
	kDel := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, 32))
	kBad := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{99}, 32))

	enc := base64.RawURLEncoding.EncodeToString
	root := Root{
		V:         1,
		Type:      "root",
		Version:   1,
		ExpiresAt: now.Unix() + 86400*365,
		Threshold: 2,
		Keys: []Key{
			{ID: "r1", PublicKey: enc(k1.Public().(ed25519.PublicKey))},
			{ID: "r2", PublicKey: enc(k2.Public().(ed25519.PublicKey))},
		},
	}
	del := &Delegation{
		V:           1,
		Type:        "delegation",
		Version:     1,
		RootVersion: 1,
		IssuedAt:    now.Unix() - 60,
		ExpiresAt:   now.Unix() + 86400*30,
		Roles: []Role{{
			KeyID:       "boot-1",
			Kind:        envelope.Bootstrap,
			Epoch:       1,
			MaxSequence: 100,
			PublicKey:   enc(kDel.Public().(ed25519.PublicKey)),
			NotBefore:   now.Unix() - 60,
			NotAfter:    now.Unix() + 86400*30,
		}},
		Revoked: []string{},
	}

	payload := EmergencyPayload{
		V:         1,
		KeyID:     "boot-1",
		Epoch:     1,
		Sequence:  5,
		IssuedAt:  now.Unix() - 10,
		ExpiresAt: now.Unix() + 3600,
		Edges: []EmergencyEdge{{
			ID:         "rescue-edge-1",
			ServerName: "rescue.netode.xyz",
			Addresses:  []string{"192.0.2.55"},
			Pins:       []string{enc(bytes.Repeat([]byte{7}, 32))},
		}},
	}

	// 1. Valid delegated emergency code.
	code, err := EncodeEmergencyCode(payload, []string{"boot-1"}, []ed25519.PrivateKey{kDel})
	if err != nil {
		t.Fatalf("EncodeEmergencyCode failed: %v", err)
	}
	got, err := VerifyEmergencyCode(code, root, del, now)
	if err != nil || len(got.Edges) != 1 || got.Edges[0].ID != "rescue-edge-1" {
		t.Fatalf("VerifyEmergencyCode delegated failed: got=%+v err=%v", got, err)
	}

	// 2. Valid 2-of-2 root-signed emergency code (works even without delegation).
	rootCode, err := EncodeEmergencyCode(payload, []string{"r1", "r2"}, []ed25519.PrivateKey{k1, k2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEmergencyCode(rootCode, root, nil, now); err != nil {
		t.Fatalf("VerifyEmergencyCode root threshold failed: %v", err)
	}

	// 3. Reject expired code.
	if _, err := VerifyEmergencyCode(code, root, del, now.Add(2*time.Hour)); !errors.Is(err, ErrEmergencyExpired) {
		t.Fatalf("expected ErrEmergencyExpired, got %v", err)
	}

	// 4. Reject forged signature.
	badCode, err := EncodeEmergencyCode(payload, []string{"boot-1"}, []ed25519.PrivateKey{kBad})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEmergencyCode(badCode, root, del, now); !errors.Is(err, ErrEmergencySignature) {
		t.Fatalf("expected ErrEmergencySignature, got %v", err)
	}

	// 5. Reject revoked key.
	revokedDel := *del
	revokedDel.Revoked = []string{"boot-1"}
	if _, err := VerifyEmergencyCode(code, root, &revokedDel, now); !errors.Is(err, ErrEmergencySignature) {
		t.Fatalf("expected ErrEmergencySignature for revoked key, got %v", err)
	}

	// 6. Reject malformed prefix / private IP.
	if _, err := VerifyEmergencyCode("INVALID-123", root, del, now); !errors.Is(err, ErrEmergencyInvalid) {
		t.Fatalf("expected ErrEmergencyInvalid, got %v", err)
	}
	badPayload := payload
	badPayload.Edges = []EmergencyEdge{{ID: "bad", ServerName: "rescue.netode.xyz", Addresses: []string{"127.0.0.1"}, Pins: payload.Edges[0].Pins}}
	if _, err := EncodeEmergencyCode(badPayload, []string{"boot-1"}, []ed25519.PrivateKey{kDel}); !errors.Is(err, ErrEmergencyInvalid) {
		t.Fatalf("expected ErrEmergencyInvalid for loopback IP, got %v", err)
	}
}
