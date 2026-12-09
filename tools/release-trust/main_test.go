package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
)

const testHost = "backup-api.netode.xyz"

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func publicKey(key ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

func inputs(t *testing.T, now time.Time) ([]byte, cache.MetadataBundle, string) {
	t.Helper()
	a, b, online := testKey(t), testKey(t), testKey(t)
	root := trust.Root{V: 1, Type: "root", Version: 1, ExpiresAt: now.Add(48 * time.Hour).Unix(),
		Threshold: 2, Keys: []trust.Key{{ID: "fixture-a", PublicKey: publicKey(a)}, {ID: "fixture-b", PublicKey: publicKey(b)}}}
	pin := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	manifest := fetch.Manifest{V: 1, Edges: []fetch.Edge{
		{ID: "fixture-edge", ServerName: testHost, Addresses: []string{"178.18.240.59"}, Pins: []string{pin}},
	}}
	identity, err := fetch.IdentityDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	issued, expires := now.Add(-time.Minute).Unix(), now.Add(time.Hour).Unix()
	role := trust.Role{KeyID: "fixture-bootstrap", Kind: envelope.Bootstrap, Epoch: 1, MaxSequence: 10,
		PublicKey: publicKey(online), NotBefore: issued, NotAfter: expires}
	delegation := trust.Delegation{V: 1, Type: "delegation", Version: 1, RootVersion: 1,
		IssuedAt: issued, ExpiresAt: expires, Roles: []trust.Role{role}, Revoked: []string{}, APIIdentityDigest: identity}
	bootstrap := map[string]any{"v": 1, "type": "bootstrap", "kid": role.KeyID, "alg": "Ed25519",
		"epoch": 1, "seq": 1, "issued_at": issued, "expires_at": now.Add(10 * time.Minute).Unix(),
		"scope": envelope.Scope{}, "data": manifest}
	bundle := cache.MetadataBundle{V: 1, Roots: []json.RawMessage{},
		Delegation: labfixture.Sign(trust.DelegationType, delegation, []string{"fixture-a", "fixture-b"}, []ed25519.PrivateKey{a, b}),
		Bootstrap:  labfixture.Sign("application/vnd.netode.bootstrap.v1+json", bootstrap, []string{role.KeyID}, []ed25519.PrivateKey{online})}
	return marshal(t, root), bundle, pin
}

func TestAcceptsSignedFreshBootstrap(t *testing.T) {
	now := time.Now()
	root, bundle, pin := inputs(t, now)
	raw := marshal(t, bundle)
	result, err := verify(root, raw, digest(root), testHost, pin, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.APIHost != testHost || result.MetadataSHA256 != digest(raw) || result.RootVersion != 1 {
		t.Fatalf("unexpected receipt: %+v", result)
	}
}

func TestRejectsMismatchedApproval(t *testing.T) {
	now := time.Now()
	root, bundle, _ := inputs(t, now)
	other, _, _ := inputs(t, now)
	raw := marshal(t, bundle)
	if _, err := verify(root, raw, digest(other), testHost, "", now); err == nil {
		t.Fatal("a different root checksum was accepted")
	}
	if _, err := verify(other, raw, digest(other), testHost, "", now); err == nil {
		t.Fatal("the wrong signing root was accepted")
	}
}

func TestRejectsUntrustedOrExpiredBootstrap(t *testing.T) {
	now := time.Now()
	root, bundle, _ := inputs(t, now)
	raw := marshal(t, bundle)
	if _, err := verify(root, raw, digest(root), testHost, "", now.Add(11*time.Minute)); err == nil {
		t.Fatal("expired locator was accepted for cold login")
	}
	if _, err := verify(root, raw, digest(root), "another-api.netode.xyz", "", now); err == nil {
		t.Fatal("unsigned hostname was accepted")
	}
	anotherPin := base64.RawURLEncoding.EncodeToString([]byte("different-observed-key-hash-data"))
	if _, err := verify(root, raw, digest(root), testHost, anotherPin, now); err == nil {
		t.Fatal("different TLS pin was accepted")
	}
	_, unrelated, _ := inputs(t, now)
	bundle.Bootstrap = unrelated.Bootstrap
	if _, err := verify(root, marshal(t, bundle), digest(root), testHost, "", now); err == nil {
		t.Fatal("bootstrap signed by another key was accepted")
	}
}

func TestRejectsRenamedLabRoot(t *testing.T) {
	root := labfixture.Root()
	for i := range root.Keys {
		root.Keys[i].ID = "renamed-" + string(rune('a'+i))
	}
	raw := marshal(t, root)
	_, err := verify(raw, nil, digest(raw), testHost, "", time.Now())
	if err == nil || err.Error() != "laboratory root key cannot authorize a release" {
		t.Fatalf("expected laboratory key rejection, got %v", err)
	}
}
