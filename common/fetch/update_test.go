package fetch_test

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
)

func TestUpdateMetadataUsesCredentialFreeFailoverAndValidatesResponse(t *testing.T) {
	for _, tc := range []struct{ operation, path string }{
		{"app_update_manifest", "/api/m/v1/app/updates"},
		{"app_update_policy", "/api/m/v1/app/update-policy"},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			checkUpdateMetadataTransport(t, tc.operation, tc.path)
		})
	}
}

func checkUpdateMetadataTransport(t *testing.T, operation, path string) {
	const signedEnvelope = `{"payload":"`
	var attempts atomic.Int32
	body := signedEnvelope + strings.Repeat("a", 8192) + `"}`
	server, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != path ||
			r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected update metadata request")
		}
		w.Header().Set("Content-Type", "application/json")
		if attempts.Add(1) == 1 {
			io.WriteString(w, `{"payload":"rejected"}`)
			return
		}
		io.WriteString(w, body)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	client := fetch.Client{MobileRealm: "production", Roots: roots,
		Edges: []fetch.Edge{{ID: "api", ServerName: "api.example",
			Addresses: []string{"93.184.216.34", "93.184.216.35"}, Pins: []string{pin}}},
		DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
		Validate: func(raw []byte, _ profile.Endpoint) error {
			if string(raw) != body {
				return errors.New("fixture rejected")
			}
			return nil
		},
	}
	if got := client.Run(context.Background(), fetch.Params{Operation: operation, Bearer: "credential"}); got.Code != "FETCH_POLICY_REJECTED" {
		t.Fatal("update operation allowed a bearer token", got.Code)
	}
	result := client.Run(context.Background(), fetch.Params{Operation: operation})
	if result.Code != "OK" || string(result.Body) != body || attempts.Load() != 2 {
		t.Fatalf("update metadata failover did not finish: %s after %d attempts", result.Code, attempts.Load())
	}
}
