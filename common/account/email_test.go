package account

import (
	"encoding/json"
	"strings"
	"testing"
)

const testNow int64 = 1800000000

func snapshot() map[string]any {
	return map[string]any{"v": 1, "account_scope": "1", "device_key_thumbprint": strings.Repeat("A", 43), "observed_at": testNow, "email": "test@example.org", "email_verified": false, "mail_state": "queued", "trial_offer_available": false}
}
func TestSnapshotIsBoundFreshStrictAndNotATrialGrant(t *testing.T) {
	v := snapshot()
	raw, _ := json.Marshal(v)
	if _, err := Decode(raw, "1", strings.Repeat("A", 43), testNow); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(map[string]any){
		func(v map[string]any) { v["account_scope"] = "2" },
		func(v map[string]any) { v["device_key_thumbprint"] = strings.Repeat("B", 43) },
		func(v map[string]any) { v["observed_at"] = testNow - 301 },
		func(v map[string]any) { v["observed_at"] = testNow + 6 },
		func(v map[string]any) { v["email_verified"] = nil },
		func(v map[string]any) { v["email_verified"] = "true" },
		func(v map[string]any) { v["trial_offer_available"] = true },
		func(v map[string]any) { v["access_token"] = "unexpected" },
		func(v map[string]any) { v["email"] = "test@example.org\r\n" },
		func(v map[string]any) { v["mail_state"] = "delivered" },
	} {
		v := snapshot()
		change(v)
		raw, _ := json.Marshal(v)
		if _, err := Decode(raw, "1", strings.Repeat("A", 43), testNow); err == nil {
			t.Fatal("invalid snapshot accepted")
		}
	}
	duplicate := strings.Replace(string(raw), `"v":1`, `"v":1,"v":1`, 1)
	if _, err := Decode([]byte(duplicate), "1", strings.Repeat("A", 43), testNow); err == nil {
		t.Fatal("duplicate accepted")
	}
}
func TestReceiptBindsAccountDeviceAndExactResendOperation(t *testing.T) {
	v := map[string]any{"v": 1, "account_scope": "1", "device_key_thumbprint": strings.Repeat("A", 43), "operation_key": strings.Repeat("B", 43), "mail_state": "accepted", "email_verified": false}
	raw, _ := json.Marshal(v)
	for _, state := range []string{"queued", "calling", "accepted", "uncertain", "failed", "skipped"} {
		v["mail_state"] = state
		raw, _ = json.Marshal(v)
		r, err := DecodeReceipt(raw, "1", strings.Repeat("A", 43), strings.Repeat("B", 43))
		if err != nil || r.Verified {
			t.Fatal("mail state conferred verification")
		}
	}
	for _, binding := range [][3]string{{"2", strings.Repeat("A", 43), strings.Repeat("B", 43)}, {"1", strings.Repeat("C", 43), strings.Repeat("B", 43)}, {"1", strings.Repeat("A", 43), strings.Repeat("D", 43)}} {
		if _, err := DecodeReceipt(raw, binding[0], binding[1], binding[2]); err == nil {
			t.Fatal("foreign receipt accepted")
		}
	}
	v["email_verified"] = nil
	raw, _ = json.Marshal(v)
	if _, err := DecodeReceipt(raw, "1", strings.Repeat("A", 43), strings.Repeat("B", 43)); err == nil {
		t.Fatal("null bool accepted")
	}
}

func TestPasswordChangeSnapshotAndReceipt(t *testing.T) {
	thumb, operation := strings.Repeat("A", 43), strings.Repeat("B", 43)
	s := snapshot()
	s["password_change_available"] = true
	raw, _ := json.Marshal(s)
	v, err := Decode(raw, "1", thumb, testNow)
	if err != nil || !v.PasswordChangeAvailable {
		t.Fatal("password-change capability lost")
	}
	s["password_change_available"] = nil
	raw, _ = json.Marshal(s)
	if _, err := Decode(raw, "1", thumb, testNow); err == nil {
		t.Fatal("null capability accepted")
	}
	r := map[string]any{"v": 1, "status": "changed", "account_scope": "1", "device_key_thumbprint": thumb, "operation_key": operation}
	raw, _ = json.Marshal(r)
	if ValidatePasswordChange(raw, "1", thumb, operation) != nil ||
		ValidatePasswordChange(raw, "2", thumb, operation) == nil ||
		ValidatePasswordChange(raw, "1", operation, operation) == nil ||
		ValidatePasswordChange(raw, "1", thumb, thumb) == nil {
		t.Fatal("password change receipt binding failed")
	}
	r["status"] = "queued"
	raw, _ = json.Marshal(r)
	if ValidatePasswordChange(raw, "1", thumb, operation) == nil {
		t.Fatal("unexpected password change status accepted")
	}
}

func TestAccountLinksSnapshotValidation(t *testing.T) {
	thumb := strings.Repeat("A", 43)
	s := snapshot()
	s["password_change_available"] = true
	s["google_linked"] = true
	s["telegram_linked"] = false
	raw, _ := json.Marshal(s)
	v, err := Decode(raw, "1", thumb, testNow)
	if err != nil || !v.GoogleLinked || v.TelegramLinked || !v.PasswordChangeAvailable {
		t.Fatalf("account links snapshot rejected: err=%v v=%+v", err, v)
	}
	s["google_linked"] = nil
	raw, _ = json.Marshal(s)
	if _, err := Decode(raw, "1", thumb, testNow); err == nil {
		t.Fatal("null google_linked accepted")
	}
}
