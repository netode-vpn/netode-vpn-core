package cache

import (
	"encoding/json"
	"testing"
)

func TestAppRoutingRequestBoundary(t *testing.T) {
	base := map[string]any{"mode": "only", "packages": []string{"com.example.browser"}, "expected_revision": 7, "confirm_direct": true, "confirm_lockdown": true, "apply_now": false}
	valid := func(p map[string]any) bool {
		raw, _ := json.Marshal(map[string]any{"v": 2, "id": "routing", "op": "set_app_routing", "params": p})
		_, err := ParseRequest(raw)
		return err == nil
	}
	if !valid(base) {
		t.Fatal("valid selection rejected")
	}
	for _, name := range []string{"mode", "packages", "expected_revision", "confirm_direct", "confirm_lockdown", "apply_now"} {
		p := map[string]any{}
		for k, v := range base {
			p[k] = v
		}
		p[name] = nil
		if valid(p) {
			t.Fatalf("null %s accepted", name)
		}
	}
	for _, row := range []struct {
		key   string
		value any
	}{
		{"packages", []string{}}, {"packages", []string{"com.a", "com.a"}},
		{"packages", []string{"com.a;reboot"}}, {"packages", []string{"com..a"}},
		{"expected_revision", -1}, {"expected_revision", 1.5},
		{"mode", "direct"}, {"mode", "strict"}, {"extra", true},
	} {
		p := map[string]any{}
		for k, v := range base {
			p[k] = v
		}
		p[row.key] = row.value
		if valid(p) {
			t.Fatalf("unsafe parameter accepted: %s", row.key)
		}
	}
}
