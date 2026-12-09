package metadatafeed

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/routing"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
	"testing"
	"time"
)

const fixtureUnixTime = 1800000000

func fixture(t *testing.T, extraRoles ...trust.Role) (Config, ed25519.PrivateKey, time.Time) {
	t.Helper()
	now := time.Unix(fixtureUnixTime, 0)
	key := labfixture.Key(70)
	m := fetch.Manifest{V: 1, Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{base64.RawURLEncoding.EncodeToString(make([]byte, 32))}}}}
	digest, _ := fetch.IdentityDigest(m)
	role := trust.Role{KeyID: "metadata-bootstrap-v1", Kind: envelope.Bootstrap, Epoch: 2, MaxSequence: 1000000, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), NotBefore: now.Unix() - 60, NotAfter: now.Unix() + 30*86400}
	c := Config{V: 1, Root: labfixture.Root(), Roots: []json.RawMessage{},
		Delegation: labfixture.DelegationWithAPIAndRoles(now, 5, nil, digest, append([]trust.Role{role}, extraRoles...)),
		Manifest:   m, KeyID: role.KeyID, TTL: 86400, Interval: 3600}
	return c, key, now
}

func TestPublishedPresetRequiresDedicatedSignatureAndKeepsGeneration(t *testing.T) {
	signer := labfixture.Key(72)
	role := trust.Role{KeyID: "lab-routing-preset", Kind: envelope.RoutingPreset, Epoch: 1, MaxSequence: 1000,
		PublicKey: base64.RawURLEncoding.EncodeToString(signer.Public().(ed25519.PublicKey)),
		NotBefore: fixtureUnixTime - 60, NotAfter: fixtureUnixTime + 86400}
	c, key, now := fixture(t, role)
	pack := func(seq uint64, domain string, issued time.Time, private ed25519.PrivateKey) json.RawMessage {
		preset := routing.CloudPreset{V: 1, Rules: []routing.PresetRule{{Kind: routing.Suffix, Value: domain}}}
		return labfixture.Sign("application/vnd.netode.routing-preset.v1+json",
			map[string]any{"v": 1, "type": envelope.RoutingPreset, "kid": role.KeyID, "alg": "Ed25519",
				"epoch": role.Epoch, "seq": seq, "issued_at": issued.Unix(), "expires_at": issued.Unix() + 7200,
				"scope": envelope.Scope{}, "data": preset}, []string{role.KeyID}, []ed25519.PrivateKey{private})
	}
	state, err := Initialize(c, key, now)
	if err != nil {
		t.Fatal(err)
	}
	c.RoutingPreset = pack(2, "sites.example", now, signer)
	raw, next, err := Generate(c, key, state, now)
	if err != nil || Check(c, key, next, raw, now) != nil {
		t.Fatal("signed preset did not pass publication and check", err)
	}
	for _, tc := range []struct {
		name   string
		preset json.RawMessage
		ok     bool
	}{
		{"repeat", c.RoutingPreset, true},
		{"advance", pack(3, "next.example", now, signer), true},
		{"rollback", pack(1, "sites.example", now, signer), false},
		{"changed same sequence", pack(2, "other.example", now, signer), false},
		{"removed", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := c
			candidate.RoutingPreset = tc.preset
			later := now.Add(time.Hour)
			update, counter, err := Generate(candidate, key, next, later)
			if err != nil {
				t.Fatal(err)
			}
			if ok := GuardPresetUpdate(c.Root, raw, update, later) == nil; ok != tc.ok {
				t.Fatalf("generation guard allowed=%t, want %t", ok, tc.ok)
			}
			if tc.name != "repeat" && Check(c, key, counter, update, later) == nil {
				t.Fatal("checked artifact with a preset differing from configuration")
			}
		})
	}
	afterExpiry := now.Add(3 * time.Hour)
	if _, _, err := Generate(c, key, next, afterExpiry); err == nil {
		t.Fatal("published expired preset")
	}
	c.RoutingPreset = pack(3, "next.example", afterExpiry, signer)
	updated, _, err := Generate(c, key, next, afterExpiry)
	if err != nil || GuardPresetUpdate(c.Root, raw, updated, afterExpiry) != nil {
		t.Fatal("valid renewal after expiry could not replace previous artifact", err)
	}
	c.RoutingPreset = pack(3, "sites.example", now, key)
	if _, _, err := Generate(c, key, next, now); err == nil {
		t.Fatal("bootstrap key signed the routing preset")
	}
}

func TestPublicationSurvivesRestartAndCannotReauthorizeIdentity(t *testing.T) {
	c, key, now := fixture(t)
	state, err := Initialize(c, key, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, next, err := Generate(c, key, state, now)
	if err != nil {
		t.Fatal(err)
	}
	if next.Sequence != 1 || state.Sequence != 0 || Check(c, key, next, raw, now) != nil {
		t.Fatal("first durable publication invalid")
	}
	// Recover from a crash between counter fsync and public rename: skip a seq.
	raw2, after, err := Generate(c, key, next, now.Add(time.Hour))
	if err != nil || after.Sequence != 2 {
		t.Fatal("counter reset after restart", err)
	}
	if Check(c, key, after, raw, now.Add(time.Hour)) != nil || Check(c, key, after, raw2, now.Add(time.Hour)) != nil {
		t.Fatal("atomic publication gap broke last known good")
	}
	if GuardCounter(next, raw2) == nil || GuardCounter(after, raw2) != nil || GuardCounter(after, raw) != nil {
		t.Fatal("stale counter rollback guard failed")
	}
	if _, _, err = Generate(c, key, after, now); err == nil {
		t.Fatal("server clock rollback accepted")
	}
	c.Manifest.Edges[0].ServerName = "attacker.example"
	if _, _, err = Generate(c, key, after, now.Add(2*time.Hour)); err == nil {
		t.Fatal("online key escalated TLS identity")
	}
}

func TestPublisherAuthorityAndCounterFailuresAreClosed(t *testing.T) {
	for _, kind := range []string{"wrong-key", "counter-epoch", "counter-key", "counter-exhausted", "ttl", "interval", "expired-policy"} {
		t.Run(kind, func(t *testing.T) {
			c, key, now := fixture(t)
			state, err := Initialize(c, key, now)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "wrong-key":
				key = labfixture.Key(71)
			case "counter-epoch":
				state.Epoch++
			case "counter-key":
				state.PublicKey = "invalid"
			case "counter-exhausted":
				state.Sequence = 1000000
			case "ttl":
				c.TTL = 86401
			case "interval":
				c.Interval = 0
			case "expired-policy":
				now = now.Add(31 * 24 * time.Hour)
			}
			if _, _, err = Generate(c, key, state, now); err == nil {
				t.Fatal("invalid publication succeeded")
			}
		})
	}
}

func TestPublishedBundlePassesIndependentClientAndClampsRoleExpiry(t *testing.T) {
	c, key, now := fixture(t)
	state, _ := Initialize(c, key, now)
	late := now.Add(30*24*time.Hour - 600*time.Second)
	raw, next, err := Generate(c, key, state, late)
	if err != nil {
		t.Fatal(err)
	}
	if Check(c, key, next, raw, late) != nil {
		t.Fatal("bounded publication invalid")
	}
	r, err := cache.Apply(nil, labfixture.Request("metadata", "install_metadata", map[string]any{"bundle": json.RawMessage(raw)}), labfixture.Root(), labfixture.Scope(), cache.Sample{Wall: late.Unix(), Elapsed: 1, Boot: 1})
	if err != nil {
		t.Fatal("independent client rejected publication", err)
	}
	status, err := cache.Apply(r.State, labfixture.Request("status", "metadata_status", map[string]any{}), labfixture.Root(), labfixture.Scope(), cache.Sample{Wall: late.Unix(), Elapsed: 1, Boot: 1})
	if err != nil || status.Response.Data.(map[string]any)["expires_at"].(int64) != now.Unix()+30*86400 {
		t.Fatal("online signer extended root-authorized role", err)
	}
	if _, _, err = Generate(c, key, next, now.Add(30*24*time.Hour-299*time.Second)); err == nil {
		t.Fatal("published beyond renewal safety window")
	}
}
