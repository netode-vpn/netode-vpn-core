package fetch_test

import (
	"encoding/base64"
	"encoding/json"
	"netode.local/netcore/common/fetch"
	"testing"
)

func TestAccountReadTokenIsProductionOnlyAndNeverBecomesProfileScope(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	thumb := enc(make([]byte, 32))
	now := int64(1800000000)
	h, _ := json.Marshal(map[string]any{"typ": "at+jwt", "alg": "EdDSA", "kid": "mobile-session-v1"})
	p, _ := json.Marshal(map[string]any{"iss": "urn:netode:mobile-api", "aud": "netode-mobile-profile", "sub": "1", "sid": enc(make([]byte, 32)), "iat": now, "exp": now + 300, "scope": "account:read", "cnf": map[string]string{"jkt": thumb}})
	raw, _ := json.Marshal(map[string]any{"access_token": enc(h) + "." + enc(p) + "." + enc(make([]byte, 64)), "refresh_token": enc(make([]byte, 32)), "token_type": "DPoP", "expires_in": 300})
	token, err := fetch.ParseProductionTokens(raw, thumb, now)
	if err != nil || !token.AccountOnly {
		t.Fatal("account token was rejected or upgraded to profile", err)
	}
	if _, err := fetch.ParseLabTokens(raw, thumb, now); err == nil {
		t.Fatal("production token accepted as lab")
	}
	if _, err := fetch.ParseProductionTokens(raw, "other-device", now); err == nil {
		t.Fatal("foreign device accepted")
	}
}

func TestAccountLoginCannotSmuggleSelectionAndInventoryHasNoBodySecrets(t *testing.T) {
	request := fetch.MobileRequest{Operation: "account_login", Email: "person@example.org", Password: "12345678", Idempotency: "abcdefghijklmnop"}
	raw, _ := json.Marshal(request)
	if _, err := fetch.ParseMobile(raw); err != nil {
		t.Fatal(err)
	}
	if fetch.ValidateMobileRealm("lab", "account_login", nil) == nil {
		t.Fatal("account credentials accepted as lab")
	}
	request.Subscription = "1"
	raw, _ = json.Marshal(request)
	if _, err := fetch.ParseMobile(raw); err == nil {
		t.Fatal("implicit subscription selection accepted")
	}
	read := fetch.MobileRequest{Operation: "subscriptions", Access: "access-token"}
	raw, _ = json.Marshal(read)
	if _, err := fetch.ParseMobile(raw); err != nil {
		t.Fatal(err)
	}
	read.Refresh = "secret"
	raw, _ = json.Marshal(read)
	if _, err := fetch.ParseMobile(raw); err == nil {
		t.Fatal("read request accepted refresh secret")
	}
}
