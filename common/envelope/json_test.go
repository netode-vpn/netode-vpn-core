package envelope

import (
	"encoding/json"
	"testing"
)

func TestUnicodeContract(t *testing.T) {
	valid := []string{
		`{"text":"\ud83d\ude80"}`,
		`{"text":"\\ud800"}`,
		`{"text":"Привет"}`,
		`{"text":"\u0041"}`,
	}
	for _, raw := range valid {
		var value map[string]json.RawMessage
		if err := decodeStrict([]byte(raw), &value); err != nil {
			t.Errorf("valid Unicode rejected: %s: %v", raw, err)
		}
	}
	invalid := []string{
		`{"text":"\udc00"}`,
		`{"text":"\ud800\u0041"}`,
		`{"text":"\ud800"}`,
		`{"text":"\ud800\uZZZZ"}`,
		`{"text":"\u123"}`,
		`{"text":"\uZZZZ"}`,
		`{"text":"unterminated`,
		`{"text":}`,
		`{"text":[}`,
		`{"text":[1,]}`,
	}
	for _, raw := range invalid {
		var value map[string]json.RawMessage
		if err := decodeStrict([]byte(raw), &value); err == nil {
			t.Errorf("invalid Unicode/JSON accepted: %s", raw)
		}
	}
}
