package cache

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/internal/labfixture"
	"testing"
)

func catalogState(t *testing.T) ([]byte, Sample) {
	state, _, sample := install(t)
	b := labfixture.Bundle(testTime, labfixture.Endpoint())
	b.V = 2
	b.Endpoints[0].Host = &profile.Host{ID: "host-bg", Name: "Bulgaria #1", Country: "BG"}
	second := b.Endpoints[0]
	second.ID = "second-protocol"
	b.Endpoints = append(b.Endpoints, second)
	r, e := Apply(state, labfixture.Request("new", "install_profile", map[string]any{"envelope": json.RawMessage(labfixture.Profile(testTime, 11, b, labfixture.Scope()))}), labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	return r.State, sample
}

func TestTemporaryAutoRequiresExplicitConnect(t *testing.T) {
	for _, tc := range []struct {
		params map[string]any
		valid  bool
	}{
		{map[string]any{"connect": true}, true},
		{map[string]any{"connect": false}, true},
		{map[string]any{"connect": true, "temporary_auto": true}, true},
		{map[string]any{"connect": false, "temporary_auto": false}, true},
		{map[string]any{"connect": false, "temporary_auto": true}, false},
		{map[string]any{"connect": true, "temporary_auto": "true"}, false},
		{map[string]any{"connect": true, "temporary_auto": nil}, false},
		{map[string]any{"temporary_auto": true}, false},
		{map[string]any{"connect": true, "temporary_auto": true, "unrecognized": true}, false},
	} {
		_, err := ParseRequest(labfixture.Request("server-check", "server_check", tc.params))
		if (err == nil) != tc.valid {
			t.Errorf("params %v, got %v, want valid=%v", tc.params, err, tc.valid)
		}
	}
}
func TestClassicProbeRequestValidation(t *testing.T) {
	for _, tc := range []struct {
		op     string
		params map[string]any
		valid  bool
	}{
		{"classic_server_check", map[string]any{"revision": "profile-1", "index": 0}, true},
		{"classic_server_check", map[string]any{"revision": "profile-1", "index": 255}, true},
		{"classic_server_check", map[string]any{"revision": "profile-1", "index": 256}, false},
		{"classic_server_check", map[string]any{"revision": "profile-1", "index": nil}, false},
		{"classic_server_check", map[string]any{"revision": "profile-1", "index": 0, "host": "extra"}, false},
		{"classic_server_status", map[string]any{"job_id": "classic-job-1"}, true},
		{"cancel_classic_server_check", map[string]any{"job_id": "classic-job-1"}, true},
		{"cancel_classic_server_check", map[string]any{}, false},
	} {
		_, err := ParseRequest(labfixture.Request("classic-probe", tc.op, tc.params))
		if (err == nil) != tc.valid {
			t.Errorf("%s with %v: got %v, want valid=%v", tc.op, tc.params, err, tc.valid)
		}
	}
}

func TestCatalogGroupedSignedLabelsAndDurableScopedSelection(t *testing.T) {
	state, sample := catalogState(t)
	params := map[string]any{"mode": "fixed", "host_id": "host-bg", "country": "BG", "favorites": []string{"host-bg"}, "favorites_only": false}
	r, e := Apply(state, labfixture.Request("prefs", "set_server_preferences", params), labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	read, e := Apply(r.State, labfixture.Request("read", "profile_status", map[string]any{}), labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	data := read.Response.Data.(map[string]any)
	hosts := data["hosts"].([]CatalogHost)
	p := data["selection"].(ServerSelection)
	if len(hosts) != 1 || len(hosts[0].EndpointIDs) != 2 || hosts[0].Country != "BG" || p.Mode != "fixed" || p.HostID != "host-bg" {
		t.Fatal("host grouping/preference lost")
	}
	var s State
	if e := json.Unmarshal(r.State, &s); e != nil {
		t.Fatal(e)
	}
	other := labfixture.Scope()
	other.AccountScope = "another-account"
	if selection(s, other).Mode != "auto" {
		t.Fatal("preference leaked to other profile")
	}
	for _, field := range []string{"host_id", "favorites", "country", "mode"} {
		altered := map[string]any{}
		for k, v := range params {
			altered[k] = v
		}
		switch field {
		case "host_id":
			altered[field] = "unknown"
		case "favorites":
			altered[field] = []string{"unknown"}
		case "country":
			altered[field] = "US"
		case "mode":
			altered[field] = "unsafe"
		}
		if _, e := Apply(r.State, labfixture.Request("bad", "set_server_preferences", altered), labfixture.Root(), labfixture.Scope(), sample); e == nil {
			t.Fatal("unknown selection accepted", field)
		}
	}
}
func TestCatalogRejectsConflictingHostsAndSpoofedLabels(t *testing.T) {
	state, _, sample := install(t)
	for _, kind := range []string{"bidi", "newline", "space", "null", "conflict", "v1-with-host", "unknown-field"} {
		t.Run(kind, func(t *testing.T) {
			b := labfixture.Bundle(testTime, labfixture.Endpoint())
			b.V = 2
			b.Endpoints[0].Host = &profile.Host{ID: "host", Name: "Verified name", Country: "BG"}
			switch kind {
			case "bidi":
				b.Endpoints[0].Host.Name = "Safe\u202eevil"
			case "newline":
				b.Endpoints[0].Host.Name = "Name\nInjected"
			case "space":
				b.Endpoints[0].Host.Name = " Name"
			case "null":
				b.Endpoints[0].Host = nil
			case "v1-with-host":
				b.V = 1
			case "conflict":
				e := b.Endpoints[0]
				e.ID = "other"
				copy := *e.Host
				copy.Country = "US"
				e.Host = &copy
				b.Endpoints = append(b.Endpoints, e)
			}
			raw := labfixture.Profile(testTime, 11, b, labfixture.Scope())
			if kind == "unknown-field" {
				var wire struct {
					Payload string `json:"payload"`
				}
				json.Unmarshal(raw, &wire)
				payload, _ := base64.StdEncoding.DecodeString(wire.Payload)
				var value map[string]any
				json.Unmarshal(payload, &value)
				value["data"].(map[string]any)["endpoints"].([]any)[0].(map[string]any)["host"].(map[string]any)["unexpected"] = "injected"
				raw = labfixture.Sign("application/vnd.netode.profile.v1+json", value, []string{"lab-profile"}, []ed25519.PrivateKey{labfixture.Key(53)})
			}
			if _, e := Apply(state, labfixture.Request("bad", "install_profile", map[string]any{"envelope": json.RawMessage(raw)}), labfixture.Root(), labfixture.Scope(), sample); e == nil {
				t.Fatal("invalid signed catalog accepted")
			}
		})
	}
}
func TestFixedServerRemovalDoesNotSilentlyMoveRecovery(t *testing.T) {
	state, sample := catalogState(t)
	for _, op := range []string{"set_server_preferences", "start"} {
		params := map[string]any{"mode": "fixed", "host_id": "host-bg", "country": "", "favorites": []string{}, "favorites_only": false}
		if op == "start" {
			params = map[string]any{"endpoint_id": "lab-node"}
		}
		r, e := Apply(state, labfixture.Request("set", op, params), labfixture.Root(), labfixture.Scope(), sample)
		if e != nil {
			t.Fatal(e)
		}
		state = r.State
	}
	b := labfixture.Bundle(testTime, labfixture.Endpoint())
	b.Endpoints[0].ID = "other-country"
	r, e := Apply(state, labfixture.Request("new", "install_profile", map[string]any{"envelope": json.RawMessage(labfixture.Profile(testTime, 12, b, labfixture.Scope()))}), labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	var s State
	json.Unmarshal(r.State, &s)
	if s.Recovery.Desired || s.Recovery.EndpointID != "lab-node" {
		t.Fatal("fixed country silently replaced")
	}
}
