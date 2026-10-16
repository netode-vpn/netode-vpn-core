package cache

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
	"testing"
)

func TestAPIIdentityExpansionPreservesPaidProfileAndRequiresRootAuthorization(t *testing.T) {
	state, _, sample := install(t)
	var original State
	if err := json.Unmarshal(state, &original); err != nil {
		t.Fatal(err)
	}
	originalProfile, _ := json.Marshal(original.Profile)
	profileCheckpoint, _ := checkpoint(original, envelope.Profile, labfixture.Scope())
	var manifest fetch.Manifest
	for step, count := range []int{1, 2, 8} {
		manifest = fetch.Manifest{V: 1}
		for i := 0; i < count; i++ {
			manifest.Edges = append(manifest.Edges, fetch.Edge{ID: fmt.Sprintf("api-%d", i), ServerName: fmt.Sprintf("api-%d.netode.test", i), Addresses: []string{"192.0.2.30"}, Pins: []string{base64.RawURLEncoding.EncodeToString(make([]byte, 32))}})
		}
		request := labfixture.Request("bootstrap", "install_bootstrap", map[string]any{"envelope": json.RawMessage(labfixture.Bootstrap(testTime, uint64(10+step), manifest))})
		if _, err := Apply(state, request, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, trust.ErrTrust) {
			t.Fatal("new identities accepted without root authorization", count, err)
		}
		digest, err := fetch.IdentityDigest(manifest)
		if err != nil {
			t.Fatal(err)
		}
		authorize := labfixture.Request("trust", "install_trust", map[string]any{"envelope": json.RawMessage(labfixture.DelegationWithAPI(testTime, uint64(2+step), nil, digest))})
		authorized, err := Apply(state, authorize, labfixture.Root(), labfixture.Scope(), sample)
		if err != nil {
			t.Fatal(err)
		}
		updated, err := Apply(authorized.State, request, labfixture.Root(), labfixture.Scope(), sample)
		if err != nil {
			t.Fatal("authorized expansion failed", count, err)
		}
		state = updated.State
		_, prepared, err := PrepareFetch(state, labfixture.Root(), labfixture.Scope(), sample)
		if err != nil || len(prepared.Edges) != count {
			t.Fatal("expanded policy unavailable", count, err)
		}
		var saved State
		_ = json.Unmarshal(state, &saved)
		paidProfile, _ := json.Marshal(saved.Profile)
		paidCheckpoint, _ := checkpoint(saved, envelope.Profile, labfixture.Scope())
		if string(paidProfile) != string(originalProfile) || paidCheckpoint != profileCheckpoint {
			t.Fatal("API expansion changed paid profile or rollback checkpoint")
		}
	}
	manifest.Edges = append(manifest.Edges, fetch.Edge{ID: "api-8", ServerName: "api-8.netode.test", Addresses: []string{"192.0.2.30"}, Pins: manifest.Edges[0].Pins})
	request := labfixture.Request("overflow", "install_bootstrap", map[string]any{"envelope": json.RawMessage(labfixture.Bootstrap(testTime, 13, manifest))})
	if _, err := Apply(state, request, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, fetch.ErrPolicy) {
		t.Fatal("ninth API identity accepted", err)
	}
}

func TestBootstrapHasSeparateAtomicRollbackScope(t *testing.T) {
	state, _, sample := install(t)
	manifest := fetch.Manifest{V: 1, Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{base64.RawURLEncoding.EncodeToString(make([]byte, 32))}}}}
	digest, err := fetch.IdentityDigest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	authorize := labfixture.Request("authorize", "install_trust", map[string]any{"envelope": json.RawMessage(labfixture.DelegationWithAPI(testTime, 2, nil, digest))})
	authorized, err := Apply(state, authorize, labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	state = authorized.State
	request := func(seq uint64, m fetch.Manifest) []byte {
		return labfixture.Request("bootstrap", "install_bootstrap", map[string]any{"envelope": json.RawMessage(labfixture.Bootstrap(testTime, seq, m))})
	}
	result, err := Apply(state, request(10, manifest), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	state = result.State
	var saved State
	_ = json.Unmarshal(state, &saved)
	if len(saved.Checkpoints) != 2 || saved.Checkpoints[0].Kind != envelope.Profile || saved.Checkpoints[1].Kind != envelope.Bootstrap {
		t.Fatal("scope conflation")
	}
	repeat, err := Apply(state, request(10, manifest), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil || repeat.Response.Code != "UNCHANGED" || string(repeat.State) != string(state) {
		t.Fatal("repeat refreshed bootstrap", err)
	}
	if _, err = Apply(state, request(9, manifest), labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, envelope.ErrRollback) {
		t.Fatal("rollback accepted", err)
	}
	changed := manifest
	changed.Edges = append([]fetch.Edge{}, manifest.Edges...)
	changed.Edges[0].Addresses = []string{"192.0.2.31"}
	if _, err = Apply(state, request(10, changed), labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, envelope.ErrRollback) {
		t.Fatal("equivocation accepted", err)
	}
	nodes, m, err := PrepareFetch(state, labfixture.Root(), labfixture.Scope(), sample)
	if err != nil || len(nodes) != 1 || len(m.Edges) != 1 {
		t.Fatal("fetch preparation failed", err)
	}
	// Fetch preparation must not arm a connection or change the profile's freshness.
	if saved.Recovery != nil || saved.Profile.FreshAt != sample.Wall {
		t.Fatal("fetch altered TUN intent")
	}
	sample.Elapsed += 86400 * 1000
	if _, _, err = PrepareFetch(state, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, envelope.ErrTime) {
		t.Fatal("expired policy accepted", err)
	}
	sample.Elapsed = 1000
	stolenIdentity := manifest
	stolenIdentity.Edges = append([]fetch.Edge{}, manifest.Edges...)
	stolenIdentity.Edges[0].ServerName = "attacker.example"
	if _, err = Apply(state, request(11, stolenIdentity), labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("online signer escalated API TLS identity", err)
	}
	stolenIdentity.Edges[0].ServerName = manifest.Edges[0].ServerName
	stolenIdentity.Edges[0].Pins = []string{base64.RawURLEncoding.EncodeToString([]byte("12345678901234567890123456789012"))}
	if _, err = Apply(state, request(11, stolenIdentity), labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("online signer replaced API TLS pin", err)
	}
	if _, err = Apply(state, request(11, changed), labfixture.Root(), labfixture.Scope(), sample); err != nil {
		t.Fatal("authorized identity could not move IP", err)
	}
	revoke := labfixture.Request("revoke", "install_trust", map[string]any{"envelope": json.RawMessage(labfixture.DelegationWithAPI(testTime, 3, []string{"lab-bootstrap"}, digest))})
	revoked, err := Apply(state, revoke, labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = PrepareFetch(revoked.State, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("revoked bootstrap accepted", err)
	}
}
