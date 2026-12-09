package fetch_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestSelectionRetryKeepsPersistedKeyAndExactBodyWithFreshProof(t *testing.T) {
	request := fetch.MobileRequest{Operation: "select", Access: "private-access", Refresh: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Subscription: "65", Idempotency: "abcdefghijklmnop"}
	var hits atomic.Int32
	var firstBody string
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Path != "/api/m/v1/auth/select" || r.Header.Get("Idempotency-Key") != request.Idempotency || r.Header.Get("Authorization") != "DPoP "+request.Access || r.Header.Get("DPoP") != "fresh-proof-"+strconv.Itoa(int(n)) {
			t.Error("selection request lost its binding")
		}
		if n == 1 {
			firstBody = string(body)
		} else if firstBody != string(body) {
			t.Error("mutation body changed on retry")
		}
		var fields map[string]string
		if json.Unmarshal(body, &fields) != nil || len(fields) != 2 || fields["subscription_id"] != "65" || fields["refresh_token"] != request.Refresh {
			t.Error("invalid typed mutation body")
		}
		if n == 1 {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{}`))
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	client := fetch.Client{MobileRealm: "production", Roots: roots, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.20", "192.0.2.21"}, Pins: []string{pin}}},
		DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		},
		Validate: func([]byte, profile.Endpoint) error { return nil }}
	var proofs atomic.Int32
	result := client.RunMobile(context.Background(), request, func(method, target, access, nonce string) (string, error) {
		if method != "POST" || target != "https://api.example/api/m/v1/auth/select" || access != request.Access {
			t.Error("wrong proof target")
		}
		return "fresh-proof-" + strconv.Itoa(int(proofs.Add(1))), nil
	})
	if result.Code != "OK" || hits.Load() != 2 || proofs.Load() != 2 {
		t.Fatal("bounded retry failed", result.Code, hits.Load(), proofs.Load())
	}
}

func TestProductionSelectionTokenBindsExactSubscriptionAndRejectsMalformedScopes(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	thumb := enc(make([]byte, 32))
	now := int64(1800000000)
	header, _ := json.Marshal(map[string]any{"typ": "at+jwt", "alg": "EdDSA", "kid": "mobile-session-v1"})
	for _, scope := range []string{"profile:subscription:65", "profile:subscription:0", "profile:subscription:065", "profile:subscription:1x", "profile:subscription:99999999999", "profile:subscription:65:other"} {
		claims, _ := json.Marshal(map[string]any{"iss": "urn:netode:mobile-api", "aud": "netode-mobile-profile", "sub": "1", "sid": thumb, "iat": now, "exp": now + 300, "scope": scope, "cnf": map[string]string{"jkt": thumb}})
		body, _ := json.Marshal(map[string]any{"access_token": enc(header) + "." + enc(claims) + "." + enc(make([]byte, 64)), "refresh_token": thumb, "token_type": "DPoP", "expires_in": 300})
		value, err := fetch.ParseProductionTokens(body, thumb, now)
		if scope == "profile:subscription:65" {
			if err != nil || value.SubscriptionID != "65" || value.AccountOnly {
				t.Fatal("valid scoped token rejected", err)
			}
		} else if err == nil {
			t.Fatal("malformed selection accepted", scope)
		}
		if _, err := fetch.ParseStagingTokens(body, thumb, now); err == nil {
			t.Fatal("production scope leaked into staging")
		}
	}
}

func TestSelectionRequiresRefreshProofAndProductionRealm(t *testing.T) {
	valid := fetch.MobileRequest{Operation: "select", Access: "private-access", Refresh: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Subscription: "65", Idempotency: "abcdefghijklmnop"}
	raw, _ := json.Marshal(valid)
	if _, err := fetch.ParseMobile(raw); err != nil {
		t.Fatal(err)
	}
	for _, realm := range []string{"lab", "staging", ""} {
		if fetch.ValidateMobileRealm(realm, "select", nil) == nil {
			t.Fatal("selection escaped production realm")
		}
	}
	for _, bad := range []fetch.MobileRequest{{Operation: "select", Subscription: "65", Idempotency: valid.Idempotency}, {Operation: "select", Access: valid.Access, Refresh: valid.Refresh, Subscription: "065", Idempotency: valid.Idempotency}, {Operation: "select", Access: valid.Access, Refresh: valid.Refresh, Subscription: "65"}} {
		raw, _ := json.Marshal(bad)
		if _, err := fetch.ParseMobile(raw); err == nil {
			t.Fatal("incomplete mutation accepted")
		}
	}
}

func TestProxyAuthErrorDoesNotDiscardSelectionOrStopBackupAttempts(t *testing.T) {
	for _, status := range []int{400, 401, 403, 409} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var hits atomic.Int32
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				if hits.Add(1) == 1 {
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(status)
					_, _ = w.Write([]byte("<html>Gateway unavailable</html>"))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write([]byte(`{}`))
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			client := fetch.Client{MobileRealm: "production", Roots: roots, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.20", "192.0.2.21"}, Pins: []string{pin}}},
				DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
				}, Validate: func([]byte, profile.Endpoint) error { return nil }}
			request := fetch.MobileRequest{Operation: "select", Access: "private-access", Refresh: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Subscription: "65", Idempotency: "abcdefghijklmnop"}
			result := client.RunMobile(context.Background(), request, func(string, string, string, string) (string, error) { return "fresh-device-proof", nil })
			if result.Code != "OK" || hits.Load() != 2 || len(result.Attempts) != 2 || result.Attempts[0].Code != "FETCH_HTTP_FAILED" {
				t.Fatal("gateway error became an authorization decision", result.Code, hits.Load(), result.Attempts)
			}
		})
	}
}
