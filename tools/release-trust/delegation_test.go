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
	"netode.local/netcore/common/metadatafeed"
	"netode.local/netcore/common/trust"
)

func TestOfflineDelegationToReleaseBootstrap(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	a, b, c := testKey(t), testKey(t), testKey(t)
	bootstrap, profile := testKey(t), testKey(t)
	root := trust.Root{V: 1, Type: "root", Version: 1, ExpiresAt: now.Add(72 * time.Hour).Unix(),
		Threshold: 2, Keys: []trust.Key{{ID: "owner-a", PublicKey: publicKey(a)},
			{ID: "owner-b", PublicKey: publicKey(b)}, {ID: "owner-c", PublicKey: publicKey(c)}}}
	pin := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	manifest := fetch.Manifest{V: 1, Edges: []fetch.Edge{
		{ID: "pilot-api", ServerName: testHost, Addresses: []string{"178.18.240.59"}, Pins: []string{pin}},
	}}
	identity, err := fetch.IdentityDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	issued, expires := now.Add(-time.Minute).Unix(), now.Add(48*time.Hour).Unix()
	d := trust.Delegation{V: 1, Type: "delegation", Version: 1, RootVersion: root.Version,
		IssuedAt: issued, ExpiresAt: expires, APIIdentityDigest: identity, Revoked: []string{},
		Roles: []trust.Role{
			{KeyID: "test-bootstrap", Kind: envelope.Bootstrap, Epoch: 1, MaxSequence: 100, PublicKey: publicKey(bootstrap), NotBefore: issued, NotAfter: expires},
			{KeyID: "test-profile", Kind: envelope.Profile, Epoch: 1, MaxSequence: 100, PublicKey: publicKey(profile), NotBefore: issued, NotAfter: expires},
		}}
	rootBytes, payload, manifestBytes := marshal(t, root), marshal(t, d), marshal(t, manifest)
	prepared, pae, err := unsignedDelegation(rootBytes, payload, manifestBytes, digest(rootBytes), now)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(id string, key ed25519.PrivateKey) detachedSignature {
		return detachedSignature{id, base64.StdEncoding.EncodeToString(ed25519.Sign(key, pae))}
	}
	signatureA, signatureB := sign("owner-a", a), sign("owner-b", b)
	if _, err := assembleDelegation(prepared, payload, []detachedSignature{signatureA}, now); err == nil {
		t.Fatal("one custodian was enough to authorize the delegation")
	}
	if _, err := assembleDelegation(prepared, payload, []detachedSignature{signatureA, signatureA}, now); err == nil {
		t.Fatal("duplicate signatures met the threshold")
	}
	changed := append(append([]byte(nil), payload...), '\n')
	signatures := []detachedSignature{signatureA, signatureB}
	if _, err := assembleDelegation(prepared, changed, signatures, now); err == nil {
		t.Fatal("altered delegation bytes passed existing signatures")
	}
	tampered := manifest
	tampered.Edges = append([]fetch.Edge(nil), manifest.Edges...)
	tampered.Edges[0].ServerName = "another.netode.xyz"
	if _, _, err := unsignedDelegation(rootBytes, payload, marshal(t, tampered), digest(rootBytes), now); err == nil {
		t.Fatal("a different TLS identity was accepted")
	}
	signed, err := assembleDelegation(prepared, payload, signatures, now)
	if err != nil {
		t.Fatal(err)
	}
	config := metadatafeed.Config{V: 1, Root: root, Roots: []json.RawMessage{}, Delegation: signed,
		Manifest: manifest, KeyID: "test-bootstrap", TTL: 3600, Interval: 300}
	counter, err := metadatafeed.Initialize(config, bootstrap, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := metadatafeed.Generate(config, profile, counter, now); err == nil {
		t.Fatal("profile signer can publish bootstrap")
	}
	seed, issuedCounter, err := metadatafeed.Generate(config, bootstrap, counter, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify(rootBytes, seed, digest(rootBytes), testHost, pin, now); err != nil {
		t.Fatal(err)
	}
	initialSample := cache.Sample{Wall: now.Unix(), Boot: 1}
	state, err := cache.SeedMetadata(seed, root, initialSample)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(5 * time.Minute)
	refreshed, _, err := metadatafeed.Generate(config, bootstrap, issuedCounter, later)
	if err != nil {
		t.Fatal(err)
	}
	sample := cache.Sample{Wall: later.Unix(), Elapsed: (5 * time.Minute).Milliseconds(), Boot: 1}
	install := func(raw []byte) []byte {
		return marshal(t, map[string]any{"v": 2, "id": "release-update", "op": "install_metadata",
			"params": map[string]json.RawMessage{"bundle": raw}})
	}
	update, err := cache.Apply(state, install(refreshed), root, envelope.Scope{}, sample)
	if err != nil || update.Response.Code != "OK" {
		t.Fatalf("fresh release metadata not installed: %v", err)
	}
	if _, err := cache.Apply(update.State, install(seed), root, envelope.Scope{}, sample); err == nil {
		t.Fatal("older seed could replace cached release metadata")
	}
	mirrored, err := releaseBundle(refreshed, signed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify(rootBytes, mirrored, digest(rootBytes), testHost, pin, later); err != nil {
		t.Fatal(err)
	}
	if err := checkNext(seed, mirrored, rootBytes, later); err != nil {
		t.Fatal(err)
	}
	if err := checkNext(mirrored, seed, rootBytes, later); err == nil {
		t.Fatal("release publisher accepted an older source file")
	}
}
