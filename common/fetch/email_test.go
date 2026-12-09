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
	"testing"
)

func TestEmailStatusAndResendWireContract(t *testing.T) {
	for _, operation := range []string{"account_info", "email_resend"} {
		t.Run(operation, func(t *testing.T) {
			request := fetch.MobileRequest{Operation: operation, Access: "synthetic-access"}
			if operation == "email_resend" {
				request.Idempotency = "same_email_operation_123456789"
			}
			raw, _ := json.Marshal(request)
			if _, err := fetch.ParseMobile(raw); err != nil {
				t.Fatal(err)
			}
			hits := 0
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				hits++
				expectedMethod, expectedPath, expectedBody := "GET", "/api/m/v1/account", ""
				if operation == "email_resend" {
					expectedMethod, expectedPath, expectedBody = "POST", "/api/m/v1/auth/email-resend", "{}"
				}
				body, _ := io.ReadAll(r.Body)
				if r.Method != expectedMethod || r.URL.Path != expectedPath || string(body) != expectedBody || r.Header.Get("Authorization") != "DPoP synthetic-access" || r.Header.Get("Idempotency-Key") != request.Idempotency {
					t.Error("email wire policy mismatch")
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`))
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			client := fetch.Client{MobileRealm: "production", Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.20"}, Pins: []string{pin}}}, Validate: func([]byte, profile.Endpoint) error { return nil }, Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			}}
			result := client.RunMobile(context.Background(), request, func(_, _, access, _ string) (string, error) {
				if access != "synthetic-access" {
					t.Error("proof access binding changed")
				}
				return "synthetic-proof", nil
			})
			if result.Code != "OK" || hits != 1 {
				t.Fatal("email request failed")
			}
			for _, realm := range []string{"lab", "staging", ""} {
				if fetch.ValidateMobileRealm(realm, operation, nil) == nil {
					t.Fatal("email operation escaped production realm")
				}
			}
		})
	}
}
