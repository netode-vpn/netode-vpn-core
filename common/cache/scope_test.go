package cache_test

import (
	"encoding/json"
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/internal/labfixture"
	"testing"
	"time"
)

func TestStoredScopeCannotAdoptUnverifiedAccountOrTamperedCache(t *testing.T) {
	now := time.Now()
	sample := cache.Sample{Wall: now.Unix(), Elapsed: 1000, Boot: 1}
	state, e := cache.Apply(nil, labfixture.Request("trust", "install_trust", map[string]any{"envelope": json.RawMessage(labfixture.Delegation(now, 1, nil))}), labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	if _, ok, e := cache.StoredScope(state.State, labfixture.Root()); e != nil || ok {
		t.Fatal("scope invented without profile")
	}
	scope := envelope.Scope{AccountScope: "other-account", DeviceKeyThumbprint: labfixture.Scope().DeviceKeyThumbprint, ProfileVariant: "singbox-v1"}
	profile := labfixture.Profile(now, 1, labfixture.Bundle(now, labfixture.Endpoint()), scope)
	request := labfixture.Request("profile", "install_profile", map[string]any{"envelope": json.RawMessage(profile)})
	if _, e = cache.Apply(state.State, request, labfixture.Root(), labfixture.Scope(), sample); e == nil {
		t.Fatal("fresh self-asserted scope accepted")
	}
	installed, e := cache.Apply(state.State, request, labfixture.Root(), scope, sample)
	if e != nil {
		t.Fatal(e)
	}
	got, ok, e := cache.StoredScope(installed.State, labfixture.Root())
	if e != nil || !ok || got != scope {
		t.Fatal("saved authenticated scope missing")
	}
	var saved cache.State
	_ = json.Unmarshal(installed.State, &saved)
	saved.Profile.Raw = json.RawMessage(`{"payload":"e30="}`)
	raw, _ := json.Marshal(saved)
	if _, _, e = cache.StoredScope(raw, labfixture.Root()); e == nil {
		t.Fatal("unverified cache scope accepted")
	}
}

func TestSignedEndpointReplacementKeepsRecoveryUsableAndDoesNotArmStoppedVPN(t *testing.T) {
	for _, desired := range []bool{true, false} {
		t.Run(map[bool]string{true: "desired", false: "stopped"}[desired], func(t *testing.T) {
			now := time.Now()
			sample := cache.Sample{Wall: now.Unix(), Elapsed: 1000, Boot: 1}
			var state []byte
			apply := func(op string, params any) cache.Result {
				t.Helper()
				r, e := cache.Apply(state, labfixture.Request("scope-test", op, params), labfixture.Root(), labfixture.Scope(), sample)
				if e != nil {
					t.Fatal(e)
				}
				state = r.State
				return r
			}
			apply("install_trust", map[string]any{"envelope": json.RawMessage(labfixture.Delegation(now, 1, nil))})
			bundle := labfixture.Bundle(now, labfixture.Endpoint())
			apply("install_profile", map[string]any{"envelope": json.RawMessage(labfixture.Profile(now, 1, bundle, labfixture.Scope()))})
			apply("start", map[string]string{"endpoint_id": "lab-node"})
			if !desired {
				apply("stop", map[string]any{})
			}
			bundle.Endpoints[0].ID = "replacement-node"
			apply("install_profile", map[string]any{"envelope": json.RawMessage(labfixture.Profile(now, 2, bundle, labfixture.Scope()))})
			var saved cache.State
			_ = json.Unmarshal(state, &saved)
			if saved.Recovery == nil || saved.Recovery.EndpointID != "replacement-node" || saved.Recovery.Desired != desired {
				t.Fatal("removed endpoint broke recovery or armed stopped VPN")
			}
			apply("start", map[string]string{"endpoint_id": saved.Recovery.EndpointID})
		})
	}
}
