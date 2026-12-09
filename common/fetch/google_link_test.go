package fetch

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGoogleLinkRequiresAccountAccessAndExactReceipt(t *testing.T) {
	request := MobileRequest{Operation: "google_link", Access: "account-access",
		Idempotency: strings.Repeat("A", 43), GoogleIDToken: "YQ.Yg.Yw"}
	body, _ := json.Marshal(request)
	if _, err := ParseMobile(body); err != nil {
		t.Fatal(err)
	}
	request.Access = ""
	body, _ = json.Marshal(request)
	if _, err := ParseMobile(body); err == nil {
		t.Fatal("account link accepted without access")
	}
	if ValidateMobileRealm("staging", "google_link", nil) == nil {
		t.Fatal("Google link accepted in a fixture realm")
	}
	if err := ValidateGoogleLink([]byte(`{"v":1,"status":"linked"}`)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"v":1,"status":"linked","access_token":"unexpected"}`,
		`{"v":1,"status":"pending"}`,
		`{"v":2,"status":"linked"}`,
	} {
		if ValidateGoogleLink([]byte(raw)) == nil {
			t.Fatalf("unexpected receipt accepted: %s", raw)
		}
	}
}
