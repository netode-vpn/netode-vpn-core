package fetch_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"strings"
	"testing"
)

func registrationRequest() fetch.MobileRequest {
	return fetch.MobileRequest{Operation: "register", Email: "new@example.org", Password: "synthetic-password", ReferralCode: "example", Idempotency: "registration_same_operation_123"}
}

func TestRegistrationRejectsPrivilegeAndAmbiguousInput(t *testing.T) {
	raw, _ := json.Marshal(registrationRequest())
	if _, err := fetch.ParseMobile(raw); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(map[string]any){
		func(v map[string]any) { v["referral_code"] = nil },
		func(v map[string]any) { v["referral_code"] = "header\nvalue" },
		func(v map[string]any) { v["email_verified"] = true },
		func(v map[string]any) { v["access"] = "existing-token" },
		func(v map[string]any) { v["subscription_id"] = "1" },
		func(v map[string]any) { v["password"] = strings.Repeat("😀", 7) },
	} {
		var value map[string]any
		_ = json.Unmarshal(raw, &value)
		change(value)
		invalid, _ := json.Marshal(value)
		if _, err := fetch.ParseMobile(invalid); err == nil {
			t.Fatal("invalid registration accepted")
		}
	}
	for _, realm := range []string{"lab", "staging", ""} {
		if fetch.ValidateMobileRealm(realm, "register", nil) == nil {
			t.Fatal("registration accepted outside production realm")
		}
	}
}

func TestRegistrationLostResponseKeepsOperationAndCredentials(t *testing.T) {
	request := registrationRequest()
	hits := 0
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Method != "POST" || r.URL.Path != "/api/m/v1/auth/register" || r.Header.Get("Idempotency-Key") != request.Idempotency || r.Header.Get("Authorization") != "" {
			t.Error("registration wire contract changed")
		}
		body, _ := io.ReadAll(r.Body)
		var credentials map[string]string
		_ = json.Unmarshal(body, &credentials)
		if len(credentials) != 3 || credentials["email"] != request.Email || credentials["password"] != request.Password || credentials["referral_code"] != request.ReferralCode {
			t.Error("registration payload changed across attempts")
		}
		if hits == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"synthetic_result":true}`))
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	client := fetch.Client{MobileRealm: "production", Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.20", "192.0.2.21"}, Pins: []string{pin}}}, Validate: func([]byte, profile.Endpoint) error { return nil }, Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
	}}
	result := client.RunMobile(context.Background(), request, func(method, target, access, nonce string) (string, error) {
		if method != "POST" || target != "https://api.example/api/m/v1/auth/register" || access != "" {
			t.Error("proof not bound to registration")
		}
		return "synthetic-proof", nil
	})
	if result.Code != "OK" || hits != 2 {
		t.Fatalf("lost response recovery: %s, attempts %d", result.Code, hits)
	}
}
