package fetch

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTelegramLinkRequestsRequireAccountAccess(t *testing.T) {
	opaque := strings.Repeat("A", 43)
	for _, request := range []MobileRequest{
		{Operation: "tg_link_start", Access: "account-access", Idempotency: opaque, CodeChallenge: opaque, DeviceName: "Android"},
		{Operation: "tg_link_poll", Access: "account-access", RequestID: opaque, CodeVerifier: opaque},
		{Operation: "tg_link_code", Access: "account-access", Idempotency: opaque, TelegramCode: "ABCD-EFGH-JKLM"},
		{Operation: "tg_link_code_status", Access: "account-access", RequestID: opaque},
	} {
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseMobile(raw); err != nil {
			t.Fatalf("%s: %v", request.Operation, err)
		}
		request.Access = ""
		raw, _ = json.Marshal(request)
		if _, err := ParseMobile(raw); err == nil {
			t.Fatalf("%s accepted an unsigned account request", request.Operation)
		}
	}
}

func TestTelegramCodeLinkStatusSeparatesConsentResults(t *testing.T) {
	for _, status := range []string{"linked", "conflict", "invalid_code", "expired"} {
		body := []byte(`{"v":1,"status":"` + status + `"}`)
		if err := ValidateTelegramCodeLink(body); err != nil {
			t.Fatalf("%s: %v", status, err)
		}
	}
	for _, body := range []string{
		`{"v":1,"status":"denied"}`,
		`{"v":1,"status":"linked","access_token":"not-accepted"}`,
		`{"v":1,"status":"pending","interval":20}`,
	} {
		if err := ValidateTelegramCodeLink([]byte(body)); err == nil {
			t.Fatalf("invalid reply accepted: %s", body)
		}
	}
}

func TestTelegramLinkPollCannotReturnLoginTokens(t *testing.T) {
	for _, body := range []string{
		`{"v":1,"status":"linked"}`,
		`{"v":1,"status":"pending","interval":3}`,
	} {
		if err := ValidateTelegramLinkPoll([]byte(body)); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
	}
	for _, body := range []string{
		`{"v":1,"status":"approved","session":{}}`,
		`{"v":1,"status":"linked","session":{}}`,
		`{"v":1,"status":"pending","interval":10}`,
	} {
		if err := ValidateTelegramLinkPoll([]byte(body)); err == nil {
			t.Fatalf("invalid reply accepted: %s", body)
		}
	}
}
