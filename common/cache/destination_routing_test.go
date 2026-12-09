package cache

import "testing"

func TestDestinationRuleRequestBoundary(t *testing.T) {
	const rule = `{"kind":"domain","value":"pay.example.com","action":"vpn"}`
	for _, test := range []struct {
		op, params string
		valid      bool
	}{
		{"destination_rules_status", `{}`, true},
		{"destination_rules_status", `null`, false},
		{"destination_rules_status", `{"extra":true}`, false},
		{"apply_destination_rules", `{"expected_revision":1}`, true},
		{"apply_destination_rules", `{"expected_revision":-1}`, false},
		{"apply_destination_rules", `{"expected_revision":null}`, false},
		{"preview_destination_rule", `{"expected_revision":0,"rule":` + rule + `}`, true},
		{"add_destination_rule", `{"expected_revision":2,"rule":` + rule + `}`, true},
		{"add_destination_rule", `{"expected_revision":null,"rule":` + rule + `}`, false},
		{"add_destination_rule", `{"expected_revision":1,"rule":{"kind":"domain","Value":"example.com","action":"vpn"}}`, false},
		{"add_destination_rule", `{"expected_revision":1,"rule":{"kind":"domain","value":"example.com","action":"anything"}}`, false},
		{"remove_destination_rule", `{"expected_revision":2,"index":255}`, true},
		{"remove_destination_rule", `{"expected_revision":2,"index":256}`, false},
		{"remove_destination_rule", `{"expected_revision":2,"index":null}`, false},
	} {
		req := `{"v":2,"id":"routing","op":"` + test.op + `","params":` + test.params + `}`
		if _, err := ParseRequest([]byte(req)); (err == nil) != test.valid {
			t.Errorf("%s: unexpected result %v", req, err)
		}
	}
}
