package cache

import (
	"netode.local/netcore/internal/labfixture"
	"testing"
)

func TestRegistrationIPCRequiresExplicitStringReferral(t *testing.T) {
	for _, referral := range []any{"", "valid_referral", nil, false, 1} {
		params := map[string]any{"email": "new@example.org", "password": "synthetic-password", "referral_code": referral}
		_, err := ParseRequest(labfixture.Request("register", "session_register", params))
		_, valid := referral.(string)
		if (err == nil) != valid {
			t.Fatal("referral type policy mismatch")
		}
	}
}

func TestTelegramCodeIPCUsesOnlyCanonicalCode(t *testing.T) {
	valid := map[string]any{"code": "ABCD-EFGH-JKLM"}
	if _, err := ParseRequest(labfixture.Request("telegram", "session_telegram_code", valid)); err != nil {
		t.Fatal(err)
	}
	for _, params := range []map[string]any{
		{"code": "0000-0000-0000"},
		{"code": "ABCD-EFGH-JKLM", "device_name": "caller-controlled"},
		{"code": nil},
		{"code": 1234},
	} {
		if _, err := ParseRequest(labfixture.Request("telegram", "session_telegram_code", params)); err == nil {
			t.Fatal("accepted invalid Telegram code IPC fields")
		}
	}
}
