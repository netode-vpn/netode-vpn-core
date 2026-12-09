package netapi

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"netode.local/netcore/common/routing"
)

func TestPreviewDestinationRuleBinding(t *testing.T) {
	raw := []byte(`{"candidate":{"kind":"domain","value":"Pay.EXAMPLE.com.","action":"direct"},"existing":[{"kind":"suffix","value":"example.com","action":"vpn"}]}`)
	out, err := PreviewDestinationRule(raw, true)
	var got routing.Preview
	if err != nil || json.Unmarshal(out, &got) != nil || got.Rule.Value != "pay.example.com" || !got.StrictBlocked ||
		len(got.Conflicts) != 1 || got.Conflicts[0] != (routing.Conflict{Index: 0, Kind: routing.OppositeAction}) {
		t.Fatalf("unexpected preview %q, %v", out, err)
	}
}

func TestPreviewDestinationRuleBindingRejectsAmbiguousInput(t *testing.T) {
	const rule = `{"kind":"domain","value":"example.com","action":"vpn"}`
	for _, raw := range []string{
		`{"candidate":` + rule + `,"existing":null}`,
		`{"candidate":` + rule + `,"existing":[null]}`,
		`{"candidate":{"kind":"domain","value":null,"action":"vpn"},"existing":[]}`,
		`{"candidate":{"Kind":"domain","value":"example.com","action":"vpn"},"existing":[]}`,
		`{"candidate":{"kind":"domain","value":"example.com","action":"vpn","action":"direct"},"existing":[]}`,
		`{"candidate":` + rule + `,"existing":[],"route":{}}`,
		`{"candidate":` + rule + `,"existing":[` + strings.Repeat(rule+",", 256) + rule + `]}`,
	} {
		if _, err := PreviewDestinationRule([]byte(raw), false); !errors.Is(err, routing.ErrInvalidDestinationRule) {
			t.Errorf("expected invalid preview request, got %v", err)
		}
	}
}
