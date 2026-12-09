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

const diagnosticKey = "ced08e07-3f4b-4f1d-9ecc-8f84deb21bb6"
const report = `{"v":1,"classic":true,"on_demand":true,"phase":"STOPPED","network_available":true,"internet_validated":null,"vpn_allowed":false,"profile":"CLASSIC_SELECTED","servers":"REACHABLE","api_access":null,"failure":null,"app_version":"1.0","android_api":29}`

func TestDiagnosticReportRetainsPayloadAndKeyAfterLostResponse(t *testing.T) {
	var hits atomic.Int32
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != report || r.Method != "POST" || r.URL.Path != fetch.DiagnosticReportPath ||
			r.Header.Get("Idempotency-Key") != diagnosticKey || r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected diagnostic request")
		}
		if hits.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"v":1,"accepted":true,"operation_key":"`+diagnosticKey+`"}`)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	client := fetch.Client{MobileRealm: "production", Roots: roots,
		Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"93.184.216.34", "93.184.216.35"}, Pins: []string{pin}}},
		DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		},
		Validate: func(raw []byte, _ profile.Endpoint) error { return fetch.ValidateDiagnosticReceipt(raw, diagnosticKey) },
	}
	result := client.Run(context.Background(), fetch.Params{
		Operation: "diagnostic_report", Idempotency: diagnosticKey, Report: json.RawMessage(report),
	})
	if result.Code != "OK" || hits.Load() != 2 {
		t.Fatalf("unexpected diagnostic result %s after %d attempts", result.Code, hits.Load())
	}
}

func TestDiagnosticReportRejectsUnpreviewedData(t *testing.T) {
	for _, payload := range []string{
		strings.Replace(report, `"classic":true`, `"classic":null`, 1),
		strings.Replace(report, `"network_available":true`, `"network_available":23`, 1),
		strings.Replace(report, `"failure":null`, `"failure":"unexpected details"`, 1),
		strings.Replace(report, `"api_access":null`, `"api_access":"AVAILABLE"`, 1),
		strings.Replace(report, `"v":1`, `"v":1,"server":"192.0.2.1"`, 1),
	} {
		raw, err := json.Marshal(fetch.Params{Operation: "diagnostic_report", Idempotency: diagnosticKey, Report: json.RawMessage(payload)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fetch.ParseParams(raw); err == nil {
			t.Fatal("diagnostic request accepted an invalid field")
		}
	}
}
