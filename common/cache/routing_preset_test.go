package cache

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/routing"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
)

func TestCloudPresetMetadataReview(t *testing.T) {
	const id = "lab-routing-preset"
	const signedType = "application/vnd.netode.routing-preset.v1+json"
	key := labfixture.Key(57)
	role := trust.Role{KeyID: id, Kind: envelope.RoutingPreset, Epoch: 1, MaxSequence: 1000,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		NotBefore: testTime.Unix() - 60, NotAfter: testTime.Unix() + 86400}
	pack := func(kid string, signer ed25519.PrivateKey, sequence uint64, rules []routing.PresetRule, exp int64) json.RawMessage {
		return labfixture.Sign(signedType, map[string]any{"v": 1, "type": envelope.RoutingPreset,
			"kid": kid, "alg": "Ed25519", "epoch": 1, "seq": sequence,
			"issued_at": testTime.Unix() - 30, "expires_at": testTime.Unix() + exp,
			"scope": envelope.Scope{}, "data": routing.CloudPreset{V: 1, Rules: rules},
		}, []string{kid}, []ed25519.PrivateKey{signer})
	}
	state, sample, m := metadataFixture(t)
	digest, _ := fetch.IdentityDigest(m)
	bundle := MetadataBundle{V: 1, Roots: []json.RawMessage{},
		Delegation: labfixture.DelegationWithAPIAndRole(testTime, 3, nil, digest, &role),
		Bootstrap:  labfixture.Bootstrap(testTime, 11, m),
	}
	apply := func(before []byte, op string, params any) (Result, error) {
		return Apply(before, labfixture.Request("preset", op, params), labfixture.Root(), labfixture.Scope(), sample)
	}
	urls := []routing.PresetRule{{Kind: routing.Suffix, Value: "sites.example"}, {Kind: routing.Domain, Value: "first.example"}}
	sharedRole := role
	sharedRole.PublicKey = base64.RawURLEncoding.EncodeToString(labfixture.Key(55).Public().(ed25519.PublicKey))
	sharedDelegation := labfixture.DelegationWithAPIAndRole(testTime, 3, nil, digest, &sharedRole)
	if _, err := apply(state, "install_trust", map[string]any{"envelope": json.RawMessage(sharedDelegation)}); !errors.Is(err, trust.ErrTrust) {
		t.Fatalf("bootstrap key could also be delegated routing authority: %v", err)
	}
	bundle.RoutingPreset = pack("lab-bootstrap", labfixture.Key(55), 1, urls, 1200)
	if _, err := apply(state, "install_metadata", map[string]any{"bundle": bundle}); !errors.Is(err, trust.ErrTrust) {
		t.Fatalf("bootstrap signer could authorize direct routing: %v", err)
	}
	bundle.RoutingPreset = pack(id, key, 1, urls, 1200)
	installed, err := apply(state, "install_metadata", map[string]any{"bundle": bundle})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus := func(state []byte, added, removed int, sequence uint64) {
		t.Helper()
		r, err := apply(state, "routing_preset_status", map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		status := r.Response.Data.(PresetStatus)
		if !status.Available || status.Sequence != sequence || status.Pending != (added+removed != 0) ||
			len(status.Added) != added || len(status.Removed) != removed {
			t.Fatalf("unexpected status %+v", status)
		}
	}
	assertStatus(installed.State, 2, 0, 1)
	selectFirst := map[string]any{"epoch": 1, "sequence": 1}
	if _, err := apply(installed.State, "select_routing_preset", selectFirst); !errors.Is(err, envelope.ErrRollback) {
		t.Fatalf("unreviewed rules could be selected: %v", err)
	}
	if _, _, routingOnly, err := PrepareMetadataFetch(installed.State, labfixture.Root(), labfixture.Scope(), sample); err != nil || !routingOnly {
		t.Fatalf("accepted preset did not select its metadata feed: %v", err)
	}
	viewed, err := apply(installed.State, "review_routing_preset", map[string]any{"epoch": 1, "sequence": 1})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(viewed.State, 0, 0, 1)
	checkSelected := func(state []byte, count int, first string) {
		t.Helper()
		raw, err := SelectedRoutingPreset(state, labfixture.Root(), sample)
		if err != nil || (len(raw) == 0) != (count == 0) {
			t.Fatalf("unexpected selected bytes: %v", err)
		}
		if count > 0 {
			preset, err := routing.DecodeCloudPreset(raw)
			if err != nil || len(preset.Rules) != count || preset.Rules[0].Value != first {
				t.Fatalf("wrong selected rules: %+v, %v", preset, err)
			}
		}
	}
	checkSelected(viewed.State, 0, "")
	selected, err := apply(viewed.State, "select_routing_preset", selectFirst)
	if err != nil {
		t.Fatal(err)
	}
	checkSelected(selected.State, 2, "first.example")
	next := []routing.PresetRule{{Kind: routing.Domain, Value: "new.example"}, urls[0]}
	second, err := apply(selected.State, "install_routing_preset", map[string]any{"envelope": pack(id, key, 2, next, 1200)})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(second.State, 1, 1, 2)
	checkSelected(second.State, 2, "first.example")
	reviewSecond := map[string]any{"epoch": 1, "sequence": 2}
	reviewed, err := apply(second.State, "review_routing_preset", reviewSecond)
	if err != nil {
		t.Fatal(err)
	}
	checkSelected(reviewed.State, 2, "first.example")
	if _, err := apply(reviewed.State, "select_routing_preset", selectFirst); !errors.Is(err, envelope.ErrRollback) {
		t.Fatalf("stale choice was accepted: %v", err)
	}
	chosen, err := apply(reviewed.State, "select_routing_preset", reviewSecond)
	if err != nil {
		t.Fatal(err)
	}
	checkSelected(chosen.State, 2, "new.example")
	disabled, err := apply(chosen.State, "select_routing_preset", map[string]any{"epoch": 0, "sequence": 0})
	if err != nil {
		t.Fatal(err)
	}
	checkSelected(disabled.State, 0, "")
	for _, raw := range []json.RawMessage{bundle.RoutingPreset, pack(id, key, 2, urls, 1200)} {
		if _, err := apply(second.State, "install_routing_preset", map[string]any{"envelope": raw}); !errors.Is(err, envelope.ErrRollback) {
			t.Fatalf("rollback or equivocation accepted: %v", err)
		}
	}
	if _, err := apply(second.State, "review_routing_preset", map[string]any{"epoch": 1, "sequence": 1}); !errors.Is(err, envelope.ErrRollback) {
		t.Fatalf("stale review accepted: %v", err)
	}
	r, err := apply(second.State, "install_routing_preset", map[string]any{"envelope": pack(id, key, 2, next, 1200)})
	if err != nil || r.Response.Code != "UNCHANGED" {
		t.Fatalf("identical envelope changed the review state: %v", err)
	}
	assertStatus(r.State, 1, 1, 2)
	revoked, err := apply(second.State, "install_trust", map[string]any{"envelope": json.RawMessage(labfixture.DelegationWithAPI(testTime, 4, []string{id}, digest))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := apply(revoked.State, "routing_preset_status", map[string]any{}); !errors.Is(err, trust.ErrTrust) {
		t.Fatalf("revoked preset still available: %v", err)
	}
	checkSelected(revoked.State, 0, "")
	sample.Wall += 1201
	sample.Elapsed += 1201 * 1000
	if _, err := apply(second.State, "routing_preset_status", map[string]any{}); !errors.Is(err, envelope.ErrTime) {
		t.Fatalf("expired preset still available: %v", err)
	}
	checkSelected(second.State, 0, "")
}
