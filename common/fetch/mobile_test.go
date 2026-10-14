package fetch_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStagingPasswordIsRestrictedBeforeProofOrDial(t *testing.T) {
	r := fetch.MobileRequest{Operation: "staging_login", Email: "android@netode.invalid", Password: "synthetic-password", Subscription: "1", Idempotency: "abcdefghijklmnop"}
	raw, _ := json.Marshal(r)
	if _, e := fetch.ParseMobile(raw); e != nil {
		t.Fatal("valid synthetic request rejected")
	}
	r.Email = "person@example.org"
	raw, _ = json.Marshal(r)
	if _, e := fetch.ParseMobile(raw); e == nil {
		t.Fatal("real account accepted by staging path")
	}
	r.Email = "android@netode.invalid"
	client := fetch.Client{Roots: x509.NewCertPool(), Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "cdn", ServerName: "api.example", Addresses: []string{"192.0.2.20"}, Pins: []string{strings.Repeat("A", 43)}}},
		Validate: func([]byte, profile.Endpoint) error { return nil },
		Dial: func(context.Context, profile.Endpoint, string) (net.Conn, error) {
			t.Fatal("password reached an unauthorized origin")
			return nil, fetch.ErrPolicy
		}}
	result := client.RunMobile(context.Background(), r, func(string, string, string, string) (string, error) {
		t.Fatal("unauthorized origin received proof")
		return "", fetch.ErrPolicy
	})
	if result.Code != "FETCH_POLICY_REJECTED" {
		t.Fatal(result.Code)
	}
}

func TestMobileProofPolicyRejectsBeforeDial(t *testing.T) {
	_, ca, pin := server(t, "api.example", func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	var calls atomic.Int32
	client := fetch.Client{Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.20"}, Pins: []string{pin}}}, Validate: func([]byte, profile.Endpoint) error { return nil }, Dial: func(context.Context, profile.Endpoint, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("must not dial")
	}}
	for _, proof := range []string{"", "invalid\r\nheader", strings.Repeat("x", 8193)} {
		result := client.RunMobile(context.Background(), fetch.MobileRequest{Operation: "profile", Access: "private-test-token"}, func(string, string, string, string) (string, error) { return proof, nil })
		if result.Code != "DEVICE_PROOF_FAILED" || calls.Load() != 0 || len(result.Body) != 0 {
			t.Fatal("invalid proof reached transport")
		}
	}
	if _, e := fetch.ParseMobile([]byte(`{"operation":"profile","access":"x","refresh":"","grant":"","subscription_id":"","idempotency_key":"","url":"https://attacker.example"}`)); e == nil {
		t.Fatal("URL override accepted")
	}
}
func TestMobileTerminalResponsesAreNotRetried(t *testing.T) {
	for _, status := range []int{400, 401, 403, 409, 429} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var hits atomic.Int32
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if status == 429 {
					w.Header().Set("Retry-After", "120")
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"v":1,"error":"invalid_token"}`))
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			client := fetch.Client{Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "primary", ServerName: "api.example", Addresses: []string{"192.0.2.20", "192.0.2.21"}, Pins: []string{pin}}}, Validate: func([]byte, profile.Endpoint) error { return nil }, Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			}}
			result := client.RunMobile(context.Background(), fetch.MobileRequest{Operation: "profile", Access: "private-test-token"}, func(string, string, string, string) (string, error) { return "public-test-proof", nil })
			if result.HTTPStatus != status || hits.Load() != 1 || len(result.Body) != 0 {
				t.Fatal("terminal failure retried")
			}
			if status == 429 && result.RetryAfter != 120 {
				t.Fatal("retry-after lost")
			}
		})
	}
}
func TestMobileRejectsUnsignedResponseMetadata(t *testing.T) {
	for _, header := range []struct{ cache, content string }{{"not-no-store", "application/json"}, {"no-store", "application/jsonx"}, {"no-store", "text/plain"}} {
		t.Run(header.cache+header.content, func(t *testing.T) {
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cache-Control", header.cache)
				w.Header().Set("Content-Type", header.content)
				_, _ = w.Write([]byte(`{}`))
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			var validated atomic.Bool
			client := fetch.Client{Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.20"}, Pins: []string{pin}}}, Validate: func([]byte, profile.Endpoint) error { validated.Store(true); return nil }, Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			}}
			r := client.RunMobile(context.Background(), fetch.MobileRequest{Operation: "profile", Access: "private-test-token"}, func(string, string, string, string) (string, error) { return "public-test-proof", nil })
			if validated.Load() || r.Code == "OK" || len(r.Body) != 0 {
				t.Fatal("response metadata accepted")
			}
		})
	}
}
