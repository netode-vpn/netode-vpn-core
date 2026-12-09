package cache

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/internal/labfixture"
	"testing"
	"time"
)

func metadataFixture(t *testing.T) ([]byte, Sample, fetch.Manifest) {
	t.Helper()
	state, _, sample := install(t)
	m := fetch.Manifest{V: 1, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{base64.RawURLEncoding.EncodeToString(make([]byte, 32))}}}}
	digest, _ := fetch.IdentityDigest(m)
	bundle := MetadataBundle{V: 1, Roots: []json.RawMessage{}, Delegation: labfixture.DelegationWithAPI(testTime, 2, nil, digest), Bootstrap: labfixture.Bootstrap(testTime, 10, m)}
	r, err := Apply(state, labfixture.Request("metadata", "install_metadata", map[string]any{"bundle": bundle}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	return r.State, sample, m
}

func TestSubscriptionClassificationUsesCurrentRootAuthorizedManifest(t *testing.T) {
	state, sample, manifest := metadataFixture(t)
	manifest.SubscriptionHosts = []string{"legacy.example.com"}
	const input = "https://legacy.example.com/sub/user/key"
	digest, _ := fetch.IdentityDigest(manifest)
	bundle := MetadataBundle{V: 1, Roots: []json.RawMessage{}, Delegation: labfixture.DelegationWithAPI(testTime, 3, nil, digest),
		Bootstrap: labfixture.Bootstrap(testTime, 11, manifest)}
	signed, err := Apply(state, labfixture.Request("hosts", "install_metadata", map[string]any{"bundle": bundle}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	if found, err := IsNetodeSubscription(signed.State, labfixture.Root(), sample, input); !found || err != nil {
		t.Fatal("could not classify root-authorized historical host", err)
	}
	manifest.SubscriptionHosts = []string{"new.example.com"}
	bundle.Bootstrap = labfixture.Bootstrap(testTime, 12, manifest)
	if _, err = Apply(signed.State, labfixture.Request("changed-host", "install_metadata", map[string]any{"bundle": bundle}), labfixture.Root(), labfixture.Scope(), sample); err == nil {
		t.Fatal("online key changed the root-authorized host list")
	}
	sample.Elapsed += 86401 * 1000
	if found, err := IsNetodeSubscription(signed.State, labfixture.Root(), sample, input); found || !errors.Is(err, envelope.ErrTime) {
		t.Fatal("expired manifest authorized a credential source", err)
	}
}

func TestExpiredLocatorRefreshNeverRenewsPaidAccess(t *testing.T) {
	state, sample, m := metadataFixture(t)
	var old State
	json.Unmarshal(state, &old)
	paid, _ := json.Marshal(old.Profile)
	sample.Elapsed += 86401 * 1000
	if _, _, err := PrepareMobileFetch(state, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, envelope.ErrTime) {
		t.Fatal("expired metadata authorized session", err)
	}
	nodes, _, _, err := PrepareMetadataFetch(state, labfixture.Root(), labfixture.Scope(), sample)
	if err != nil || len(nodes) != 0 {
		t.Fatal("recovery must retain public locator but exclude expired paid nodes", err)
	}
	now := testTime.Add(86401 * time.Second)
	digest, _ := fetch.IdentityDigest(m)
	b := MetadataBundle{V: 1, Roots: []json.RawMessage{}, Delegation: labfixture.DelegationWithAPI(now, 3, nil, digest), Bootstrap: labfixture.Bootstrap(now, 11, m)}
	r, err := Apply(state, labfixture.Request("recover", "install_metadata", map[string]any{"bundle": b}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	var next State
	json.Unmarshal(r.State, &next)
	after, _ := json.Marshal(next.Profile)
	if string(paid) != string(after) {
		t.Fatal("metadata recovery changed paid cache/freshness")
	}
	if _, err = Apply(r.State, labfixture.Request("start", "start", map[string]any{"endpoint_id": "lab-node"}), labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, envelope.ErrTime) {
		t.Fatal("metadata revived expired paid access", err)
	}
	nodes, _, err = PrepareMobileFetch(r.State, labfixture.Root(), labfixture.Scope(), sample)
	if err != nil || len(nodes) != 0 {
		t.Fatal("fresh metadata should permit cold authentication without paid node", err)
	}
}

func TestMetadataBundleIsAtomicAgainstBadPartRollbackAndIdentityInjection(t *testing.T) {
	state, sample, m := metadataFixture(t)
	digest, _ := fetch.IdentityDigest(m)
	valid := MetadataBundle{V: 1, Roots: []json.RawMessage{}, Delegation: labfixture.DelegationWithAPI(testTime, 3, nil, digest), Bootstrap: labfixture.Bootstrap(testTime, 11, m)}
	for _, kind := range []string{"bootstrap-signature", "old-bootstrap", "identity-injection", "old-delegation", "missing-roots", "unknown-field"} {
		t.Run(kind, func(t *testing.T) {
			b := valid
			switch kind {
			case "bootstrap-signature":
				b.Bootstrap = append([]byte(nil), valid.Bootstrap...)
				b.Bootstrap[len(b.Bootstrap)-6] ^= 1
			case "old-bootstrap":
				b.Bootstrap = labfixture.Bootstrap(testTime, 9, m)
			case "identity-injection":
				altered := m
				altered.Edges = append([]fetch.Edge(nil), m.Edges...)
				altered.Edges[0].ServerName = "attacker.example"
				b.Bootstrap = labfixture.Bootstrap(testTime, 11, altered)
			case "old-delegation":
				b.Delegation = labfixture.DelegationWithAPI(testTime, 1, nil, digest)
			case "missing-roots":
				b.Roots = nil
			}
			raw, _ := json.Marshal(b)
			if kind == "unknown-field" {
				var values map[string]any
				json.Unmarshal(raw, &values)
				values["url"] = "https://attacker.example"
				raw, _ = json.Marshal(values)
			}
			input := append([]byte(nil), state...)
			if r, err := Apply(input, labfixture.Request("bad", "install_metadata", map[string]any{"bundle": json.RawMessage(raw)}), labfixture.Root(), labfixture.Scope(), sample); err == nil || len(r.State) != 0 {
				t.Fatal("bad composite produced a committable partial state")
			}
			if string(input) != string(state) {
				t.Fatal("input mutated on failure")
			}
		})
	}
	r, err := Apply(state, labfixture.Request("good", "install_metadata", map[string]any{"bundle": valid}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := Apply(r.State, labfixture.Request("repeat", "install_metadata", map[string]any{"bundle": valid}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil || repeated.Response.Code != "UNCHANGED" || string(repeated.State) != string(r.State) {
		t.Fatal("repeated metadata changed freshness", err)
	}
}

func TestBundledHistoricalSeedCannotFreezeClockOrAuthorizeExpiredSession(t *testing.T) {
	_, _, m := metadataFixture(t)
	digest, _ := fetch.IdentityDigest(m)
	b := MetadataBundle{V: 1, Roots: []json.RawMessage{}, Delegation: labfixture.DelegationWithAPI(testTime, 2, nil, digest), Bootstrap: labfixture.Bootstrap(testTime, 10, m)}
	raw, _ := json.Marshal(b)
	sample := Sample{Wall: testTime.Unix() + 2*86400, Elapsed: 1000, Boot: 7}
	state, err := SeedMetadata(raw, labfixture.Root(), sample)
	if err != nil {
		t.Fatal(err)
	}
	now, err := CurrentTime(state, labfixture.Root(), sample)
	if err != nil || now != sample.Wall {
		t.Fatal("historical seed rewound trusted clock", now, err)
	}
	if _, _, err = PrepareMobileFetch(state, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(err, envelope.ErrTime) {
		t.Fatal("historical seed authorized credential transport", err)
	}
	if nodes, _, _, err := PrepareMetadataFetch(state, labfixture.Root(), labfixture.Scope(), sample); err != nil || len(nodes) != 0 {
		t.Fatal("cold seed did not permit public-only recovery", err)
	}
	var seed State
	json.Unmarshal(state, &seed)
	if seed.Profile != nil || len(seed.Checkpoints) != 1 || seed.Checkpoints[0].Kind != envelope.Bootstrap {
		t.Fatal("seed introduced paid access")
	}
}
