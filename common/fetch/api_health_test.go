package fetch_test

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"sync/atomic"
	"testing"
	"time"
)

func TestAPIHealthColdStartAndBackup(t *testing.T) {
	var hits atomic.Int32
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != "GET" || r.URL.Path != "/api/m/v1/profile" || r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "" {
			t.Error("health leaked credentials or changed operation")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"v":1,"error":"invalid_token"}`)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	var dials atomic.Int32
	c := fetch.Client{MobileRealm: "production", Roots: roots, Edges: []fetch.Edge{
		{ID: "primary", ServerName: "api.example", Addresses: []string{"93.184.216.34"}, Pins: []string{pin}},
		{ID: "backup", ServerName: "api.example", Addresses: []string{"93.184.216.35"}, Pins: []string{pin}},
	}, DirectDial: func(ctx context.Context, target string) (net.Conn, error) {
		dials.Add(1)
		if target == "93.184.216.34:443" {
			return nil, errors.New("blocked")
		}
		if target != "93.184.216.35:443" {
			t.Fatal("unexpected target")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
	}, Validate: func(body []byte, _ profile.Endpoint) error {
		if string(body) != `{"v":1,"error":"invalid_token"}` {
			return errors.New("invalid health")
		}
		return nil
	}}
	r := c.Run(context.Background(), fetch.Params{Operation: "api_health"})
	if r.Code != "OK" || r.EdgeID != "backup" || len(r.Attempts) != 2 || hits.Load() != 1 || dials.Load() != 2 {
		t.Fatalf("unexpected health result: %s / %d", r.Code, len(r.Attempts))
	}
	// Supplying a direct dialer must not grant direct access to other operations.
	for _, op := range []string{"health", "profile", "lab_trace"} {
		if c.Run(context.Background(), fetch.Params{Operation: op}).Code != "FETCH_POLICY_REJECTED" {
			t.Fatalf("unintended direct operation %s", op)
		}
	}
	c.MobileRealm = "lab"
	if c.Run(context.Background(), fetch.Params{Operation: "api_health"}).Code != "FETCH_POLICY_REJECTED" {
		t.Fatal("health accepted without production realm")
	}
}

func TestAPIHealthRejectsCredentialsAndArbitraryTargets(t *testing.T) {
	for _, raw := range []string{
		`{"operation":"api_health","bearer":"token"}`,
		`{"operation":"api_health","bearer":"","url":"https://attacker.example"}`,
		`{"operation":"api_health","bearer":"","headers":{}}`,
	} {
		if _, err := fetch.ParseParams([]byte(raw)); err == nil {
			t.Fatal("unsafe health parameters accepted")
		}
	}
	if _, err := fetch.ParseParams([]byte(`{"operation":"api_health","bearer":""}`)); err != nil {
		t.Fatal(err)
	}
}

func TestAPIHealthCancellationStopsDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	c := fetch.Client{MobileRealm: "production", Roots: x509.NewCertPool(), Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"93.184.216.34"}, Pins: []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}},
		DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		},
		Validate: func([]byte, profile.Endpoint) error { return nil }}
	done := make(chan fetch.Result, 1)
	go func() { done <- c.Run(ctx, fetch.Params{Operation: "api_health"}) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("health dial did not start")
	}
	cancel()
	select {
	case r := <-done:
		if r.Code != "FETCH_CANCELLED" {
			t.Fatal(r.Code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("health cancellation did not finish")
	}
}

func TestAPIHealthRejectsUnexpectedResponsesAndContinuesToBackup(t *testing.T) {
	for _, first := range []string{"wrong-status", "wrong-type", "wrong-body", "redirect"} {
		t.Run(first, func(t *testing.T) {
			var hits atomic.Int32
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				if hits.Add(1) > 1 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(401)
					_, _ = io.WriteString(w, `{"v":1,"error":"invalid_token"}`)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch first {
				case "wrong-status":
					w.WriteHeader(200)
					_, _ = io.WriteString(w, `{"v":1,"error":"invalid_token"}`)
				case "wrong-type":
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(401)
					_, _ = io.WriteString(w, `{"v":1,"error":"invalid_token"}`)
				case "wrong-body":
					w.WriteHeader(401)
					_, _ = io.WriteString(w, `{"v":1,"error":"use_dpop_nonce"}`)
				case "redirect":
					w.Header().Set("Location", "https://attacker.example")
					w.WriteHeader(302)
				}
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			c := fetch.Client{MobileRealm: "production", Roots: roots, Edges: []fetch.Edge{
				{ID: "primary", ServerName: "api.example", Addresses: []string{"93.184.216.34"}, Pins: []string{pin}},
				{ID: "backup", ServerName: "api.example", Addresses: []string{"93.184.216.35"}, Pins: []string{pin}},
			}, DirectDial: func(ctx context.Context, target string) (net.Conn, error) {
				if target != "93.184.216.34:443" && target != "93.184.216.35:443" {
					t.Fatal("redirect target dialed")
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			}, Validate: func(b []byte, _ profile.Endpoint) error {
				if string(b) != `{"v":1,"error":"invalid_token"}` {
					return errors.New("invalid response")
				}
				return nil
			}}
			r := c.Run(context.Background(), fetch.Params{Operation: "api_health"})
			if r.Code != "OK" || r.EdgeID != "backup" || hits.Load() != 2 {
				t.Fatalf("backup failed after %s: %s", first, r.Code)
			}
		})
	}
}
