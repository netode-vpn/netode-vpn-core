package cache

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
	"testing"
)

func TestMobileBootstrapWithoutPaidProfilePreservesRollbackState(t *testing.T) {
	state, _, sample := install(t)
	manifest := fetch.Manifest{V: 1, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{base64.RawURLEncoding.EncodeToString(make([]byte, 32))}}}}
	digest, _ := fetch.IdentityDigest(manifest)
	apply := func(raw []byte, op string, body []byte) []byte {
		t.Helper()
		r, err := Apply(raw, labfixture.Request("setup", op, map[string]any{"envelope": json.RawMessage(body)}), labfixture.Root(), labfixture.Scope(), sample)
		if err != nil {
			t.Fatal(err)
		}
		return r.State
	}
	state = apply(state, "install_trust", labfixture.DelegationWithAPI(testTime, 2, nil, digest))
	state = apply(state, "install_bootstrap", labfixture.Bootstrap(testTime, 10, manifest))
	var saved State
	_ = json.Unmarshal(state, &saved)
	before, _ := json.Marshal(saved)
	nodes, _, err := PrepareMobileFetch(state, labfixture.Root(), labfixture.Scope(), sample)
	if err != nil || len(nodes) != 1 {
		t.Fatal("usable fallback missing", err)
	}
	if string(state) != string(before) {
		t.Fatal("read modified state")
	}
	// Clearing a profile retains the rollback checkpoint and must not prevent login.
	cleared, err := Apply(state, labfixture.Request("clear", "clear_profile", map[string]any{}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	nodes, m, err := PrepareMobileFetch(cleared.State, labfixture.Root(), labfixture.Scope(), sample)
	if err != nil || len(nodes) != 0 || len(m.Edges) != 1 {
		t.Fatal("cold authentication blocked", err)
	}
	if _, _, err = PrepareFetch(cleared.State, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, ErrMissing) {
		t.Fatal("legacy paid read accepted without profile", err)
	}
	// Expired or revoked access permits authentication, never node fallback.
	short := labfixture.Bundle(testTime, labfixture.Endpoint())
	short.OfflineUntil = testTime.Unix() + 1200
	short.EntitlementUntil = short.OfflineUntil
	shortState := apply(state, "install_profile", labfixture.Profile(testTime, 11, short, labfixture.Scope()))
	later := sample
	later.Elapsed += 1201 * 1000
	if nodes, _, err = PrepareMobileFetch(shortState, labfixture.Root(), labfixture.Scope(), later); err != nil || len(nodes) != 0 {
		t.Fatal("expired profile blocked recovery or became fallback", err)
	}
	revoked := apply(state, "install_trust", labfixture.DelegationWithAPI(testTime, 3, []string{"lab-profile"}, digest))
	if nodes, _, err = PrepareMobileFetch(revoked, labfixture.Root(), labfixture.Scope(), sample); err != nil || len(nodes) != 0 {
		t.Fatal("revoked profile blocked recovery or became fallback", err)
	}
	// A malformed signed profile must not be treated as merely missing access.
	saved.Profile.Raw = json.RawMessage(`{}`)
	corrupt, _ := json.Marshal(saved)
	if _, _, err = PrepareMobileFetch(corrupt, labfixture.Root(), labfixture.Scope(), sample); err == nil {
		t.Fatal("corrupt profile silently ignored")
	}
	revokedBootstrap := apply(state, "install_trust", labfixture.DelegationWithAPI(testTime, 3, []string{"lab-bootstrap"}, digest))
	if _, _, err = PrepareMobileFetch(revokedBootstrap, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("revoked bootstrap used", err)
	}
	later.Elapsed = sample.Elapsed + 86400*1000
	if _, _, err = PrepareMobileFetch(cleared.State, labfixture.Root(), labfixture.Scope(), later); !errors.Is(err, envelope.ErrTime) {
		t.Fatal("expired bootstrap used", err)
	}
}
