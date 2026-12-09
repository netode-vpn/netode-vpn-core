package fetch_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBillingOnlyTypedProductionRequests(t *testing.T) {
	plans := fetch.MobileRequest{Operation: "billing_plans", Access: "access-token"}
	quote := fetch.MobileRequest{Operation: "billing_quote", Access: "access-token", Plan: "vpn_1m", PaymentMethod: "sbp", CatalogRevision: strings.Repeat("A", 43)}
	for _, r := range []fetch.MobileRequest{plans, quote} {
		raw, _ := json.Marshal(r)
		if _, err := fetch.ParseMobile(raw); err != nil {
			t.Fatal(err)
		}
		for _, realm := range []string{"lab", "staging", ""} {
			if fetch.ValidateMobileRealm(realm, r.Operation, nil) == nil {
				t.Fatal("billing admitted outside production")
			}
		}
		if fetch.ValidateMobileRealm("production", r.Operation, nil) != nil {
			t.Fatal("production rejected")
		}
	}
	quote.Subscription = "01"
	raw, _ := json.Marshal(quote)
	if _, err := fetch.ParseMobile(raw); err == nil {
		t.Fatal("leading-zero target accepted")
	}
	plans.Plan = "vpn_1m"
	raw, _ = json.Marshal(plans)
	if _, err := fetch.ParseMobile(raw); err == nil {
		t.Fatal("smuggled quote data")
	}
}

func TestBillingGateway409RetriesButRecognizedPriceChangeStops(t *testing.T) {
	for _, known := range []bool{false, true} {
		var hits atomic.Int32
		s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/m/v1/billing/quote" || r.Method != "POST" || r.Header.Get("Authorization") != "DPoP access-token" {
				t.Error("wrong request contract")
			}
			var payload map[string]any
			if json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload) != 4 || payload["subscription_id"] != nil || payload["plan_id"] != "vpn_1m" {
				t.Error("unsafe quote request")
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			if hits.Add(1) == 1 {
				w.WriteHeader(409)
				if known {
					_, _ = w.Write([]byte(`{"v":1,"error":"billing_quote_changed"}`))
				} else {
					_, _ = w.Write([]byte(`{"error":"other-gateway-protocol"}`))
				}
				return
			}
			_, _ = w.Write([]byte(`{}`))
		})
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		client := fetch.Client{MobileRealm: "production", Roots: roots, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.20", "192.0.2.21"}, Pins: []string{pin}}},
			DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			}, Validate: func([]byte, profile.Endpoint) error { return nil }}
		request := fetch.MobileRequest{Operation: "billing_quote", Access: "access-token", Plan: "vpn_1m", PaymentMethod: "sbp", CatalogRevision: strings.Repeat("A", 43)}
		result := client.RunMobile(context.Background(), request, func(string, string, string, string) (string, error) { return "device-proof", nil })
		if known {
			if result.Code != "BILLING_QUOTE_CHANGED" || hits.Load() != 1 {
				t.Fatal("price change not terminal", result.Code, hits.Load())
			}
		} else if result.Code != "OK" || hits.Load() != 2 {
			t.Fatal("gateway stopped fallback", result.Code, hits.Load())
		}
	}
}
