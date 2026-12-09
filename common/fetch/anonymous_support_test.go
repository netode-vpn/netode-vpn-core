package fetch_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
)

const anonymousTicket = `{"email":"qa@example.org","category":"app","message":"The app loses its connection."}`

func TestAnonymousSupportRetriesWithSameKeyAndNoCredentials(t *testing.T) {
	var hits atomic.Int32
	server, ca, pin := server(t, "api.example", func(w http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil || string(body) != anonymousTicket || request.Method != "POST" ||
			request.URL.Path != fetch.AnonymousSupportPath || request.Header.Get("Idempotency-Key") != diagnosticKey ||
			request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Authorization") != "" ||
			request.Header.Get("DPoP") != "" || request.Header.Get("Cookie") != "" {
			t.Error("unexpected anonymous support request")
		}
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"v":1,"accepted":true,"operation_key":"`+diagnosticKey+`"}`)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	client := fetch.Client{
		MobileRealm: "production", Roots: roots,
		Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"93.184.216.34", "93.184.216.35"}, Pins: []string{pin}}},
		DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
		Validate: func(body []byte, _ profile.Endpoint) error {
			return fetch.ValidateDiagnosticReceipt(body, diagnosticKey)
		},
	}
	result := client.Run(context.Background(), fetch.Params{
		Operation: "anonymous_support", Idempotency: diagnosticKey, Ticket: json.RawMessage(anonymousTicket),
	})
	if result.Code != "OK" || hits.Load() != 2 {
		t.Fatalf("unexpected ticket result %s after %d attempts", result.Code, hits.Load())
	}
}

func TestAnonymousSupportRejectsUnexpectedTicketFields(t *testing.T) {
	for _, payload := range []string{
		strings.Replace(anonymousTicket, "qa@example.org", "qa@example.org\\n", 1),
		strings.Replace(anonymousTicket, `"app"`, `"other"`, 1),
		strings.Replace(anonymousTicket, `"category"`, `"user_id":1,"category"`, 1),
	} {
		raw, err := json.Marshal(fetch.Params{Operation: "anonymous_support", Idempotency: diagnosticKey, Ticket: json.RawMessage(payload)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fetch.ParseParams(raw); err == nil {
			t.Fatal("invalid anonymous ticket accepted")
		}
	}
}
