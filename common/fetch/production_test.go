package fetch_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"strings"
	"testing"
)

func TestProductionCredentialsRequireExplicitRealmBeforeProof(t *testing.T) {
	r := fetch.MobileRequest{Operation: "password_login", Email: "account@example.org", Password: "12345678", Subscription: "1", Idempotency: "abcdefghijklmnop"}
	raw, _ := json.Marshal(r)
	if _, e := fetch.ParseMobile(raw); e != nil {
		t.Fatal("8-byte backend password rejected")
	}
	for _, sub := range []string{"0", "-1", "01", "9223372036854775808", "sub-one"} {
		invalid := r
		invalid.Subscription = sub
		raw, _ = json.Marshal(invalid)
		if _, e := fetch.ParseMobile(raw); e == nil {
			t.Fatal("invalid backend subscription accepted", sub)
		}
	}
	for _, password := range []string{"1234567", strings.Repeat("x", 1025)} {
		invalid := r
		invalid.Password = password
		raw, _ = json.Marshal(invalid)
		if _, e := fetch.ParseMobile(raw); e == nil {
			t.Fatal("password length accepted")
		}
	}
	for _, realm := range []string{"", "lab", "staging", "other", "production"} {
		edge := fetch.Edge{ID: "api", ServerName: "staging-api.netode.test", Addresses: []string{"192.0.2.20"}, Pins: []string{strings.Repeat("A", 43)}}
		client := fetch.Client{MobileRealm: realm, Roots: x509.NewCertPool(), Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{edge}, Validate: func([]byte, profile.Endpoint) error { return nil }, Dial: func(context.Context, profile.Endpoint, string) (net.Conn, error) {
			t.Fatal("credentials reached forbidden transport")
			return nil, fetch.ErrPolicy
		}}
		result := client.RunMobile(context.Background(), r, func(string, string, string, string) (string, error) {
			t.Fatal("proof requested before realm approval")
			return "", fetch.ErrPolicy
		})
		if result.Code != "FETCH_POLICY_REJECTED" {
			t.Fatal(result.Code)
		}
	}
	edge := fetch.Edge{ID: "api", ServerName: "api.example.org", Addresses: []string{"192.0.2.20"}, Pins: []string{strings.Repeat("A", 43)}}
	for _, op := range []string{"password_login", "refresh", "profile", "logout"} {
		if fetch.ValidateMobileRealm("production", op, []fetch.Edge{edge}) != nil {
			t.Fatal("valid production identity rejected")
		}
		stage := edge
		stage.ServerName = "staging-api.netode.test"
		if fetch.ValidateMobileRealm("production", op, []fetch.Edge{stage}) == nil {
			t.Fatal("staging identity accepted for production operation", op)
		}
	}
}

func TestTokenRealmsAreExplicitAndDeviceBound(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	thumb := enc(make([]byte, 32))
	now := int64(1800000000)
	realms := []struct {
		kid, iss, aud string
		parse         func([]byte, string, int64) (fetch.Tokens, error)
	}{
		{"mobile-lab-session-1", "urn:netode:mobile-api-lab", "netode-mobile-lab-profile", fetch.ParseLabTokens},
		{"mobile-staging-session-1", "urn:netode:mobile-api-staging", "netode-mobile-staging-profile", fetch.ParseStagingTokens},
		{"mobile-session-v1", "urn:netode:mobile-api", "netode-mobile-profile", fetch.ParseProductionTokens},
	}
	for i, realm := range realms {
		h, _ := json.Marshal(map[string]any{"typ": "at+jwt", "alg": "EdDSA", "kid": realm.kid})
		claims := map[string]any{"iss": realm.iss, "aud": realm.aud, "sub": "1", "sid": enc(make([]byte, 32)), "iat": now, "exp": now + 300, "scope": "profile:read", "cnf": map[string]string{"jkt": thumb}}
		response := func() []byte {
			p, _ := json.Marshal(claims)
			r, _ := json.Marshal(map[string]any{"access_token": enc(h) + "." + enc(p) + "." + enc(make([]byte, 64)), "refresh_token": enc(make([]byte, 32)), "token_type": "DPoP", "expires_in": 300})
			return r
		}
		// Syntax checks here are downstream of pinned TLS; these are not signature tests.
		for j, validator := range realms {
			_, e := validator.parse(response(), thumb, now)
			if (e == nil) != (i == j) {
				t.Fatal("cross-realm acceptance", i, j)
			}
		}
		if _, e := realm.parse(response(), enc(make([]byte, 33)), now); e == nil {
			t.Fatal("device mismatch accepted")
		}
		if _, e := realm.parse(response(), thumb, now+300); e == nil {
			t.Fatal("expired token accepted")
		}
		claims["aud"] = "web-admin"
		if _, e := realm.parse(response(), thumb, now); e == nil {
			t.Fatal("admin token accepted")
		}
	}
}
