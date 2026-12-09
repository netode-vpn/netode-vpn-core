package fetch_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"sync/atomic"
	"testing"
	"time"
)

func TestPublicMetadataHasNoCredentialsAndFallsBackToPaidNode(t *testing.T) {
	var direct, tunneled atomic.Int32
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != fetch.MetadataPath {
			t.Error("arbitrary metadata request")
		}
		for _, h := range []string{"Authorization", "DPoP", "Cookie", "Idempotency-Key"} {
			if r.Header.Get(h) != "" {
				t.Error("metadata leaked credentials", h)
			}
		}
		w.Write([]byte(`{"signed":"fixture"}`))
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	c := fetch.Client{MobileRealm: "production", Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{pin}}},
		DirectDial: func(context.Context, string) (net.Conn, error) { direct.Add(1); return nil, errors.New("blocked") },
		Dial: func(ctx context.Context, _ profile.Endpoint, target string) (net.Conn, error) {
			tunneled.Add(1)
			if target != "192.0.2.30:443" {
				t.Error("unapproved target")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		},
		Validate: func(b []byte, _ profile.Endpoint) error {
			if string(b) != `{"signed":"fixture"}` {
				return errors.New("invalid signed data")
			}
			return nil
		}}
	r := c.RunMetadata(context.Background())
	if r.Code != "OK" || direct.Load() != 1 || tunneled.Load() != 1 {
		t.Fatal("metadata fallback failed", r.Code)
	}
	if len(r.Attempts) != 2 || r.Attempts[0].Diagnostic.Stage != "DIAL" || r.Attempts[1].Diagnostic.Stage != "COMPLETE" {
		t.Fatal("metadata failure stage absent", r.Attempts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r = c.RunMetadata(ctx); r.Code != "FETCH_CANCELLED" {
		t.Fatal("cancel ignored", r.Code)
	}
}

func TestMetadataCancellationDuringBodyClosesConnection(t *testing.T) {
	started := make(chan struct{}, 1)
	closed := make(chan struct{}, 1)
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte(`{"partial":`))
		w.(http.Flusher).Flush()
		started <- struct{}{}
		<-r.Context().Done()
		closed <- struct{}{}
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	c := fetch.Client{MobileRealm: "production", Roots: roots,
		Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{pin}}},
		DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		}, Validate: func([]byte, profile.Endpoint) error { t.Error("partial metadata was validated"); return nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan fetch.Result, 1)
	go func() { done <- c.RunMetadata(ctx) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("body transfer did not start")
	}
	cancel()
	select {
	case got := <-done:
		if got.Code != "FETCH_CANCELLED" || len(got.Body) != 0 {
			t.Fatal("cancelled partial body accepted", got.Code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("metadata cancellation did not return")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("metadata cancellation leaked connection")
	}
}

func TestMetadataMirrorAuthorizationErrorDoesNotBlockOtherMirrors(t *testing.T) {
	var denied, good atomic.Int32
	first, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) { denied.Add(1); w.WriteHeader(403) })
	second, ca2, pin2 := server(t, "backup.example", func(w http.ResponseWriter, r *http.Request) { good.Add(1); w.Write([]byte(`{}`)) })
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	roots.AddCert(ca2)
	c := fetch.Client{MobileRealm: "production", Roots: roots, Edges: []fetch.Edge{
		{ID: "first", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{pin}},
		{ID: "backup", ServerName: "backup.example", Addresses: []string{"192.0.2.31"}, Pins: []string{pin2}}},
		DirectDial: func(ctx context.Context, target string) (net.Conn, error) {
			address := first.Listener.Addr().String()
			if target == "192.0.2.31:443" {
				address = second.Listener.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		},
		Validate: func([]byte, profile.Endpoint) error { return nil }}
	r := c.RunMetadata(context.Background())
	if r.Code != "OK" || denied.Load() != 1 || good.Load() != 1 {
		t.Fatal("bad mirror suppressed working public recovery", r.Code)
	}
	if len(r.Attempts) != 2 || r.Attempts[0].Diagnostic.Stage != "HTTP_STATUS" || r.Attempts[0].Diagnostic.HTTPStatus != 403 {
		t.Fatal("mirror rejection hidden by generic transport code", r.Attempts)
	}
}

func TestRoutingMetadataSeparatesLegacyFallback(t *testing.T) {
	for _, test := range []struct {
		name      string
		routing   string
		prefer    bool
		fallback  bool
		want      string
		wantCalls int32
	}{
		{"old client", "", false, false, "OK", 0},
		{"v2 preferred", `{"routing_preset":{}}`, true, true, "OK", 1},
		{"legacy fallback", "", true, true, "OK", 1},
		{"legacy body on v2 rejected", `{"routing_preset":null}`, true, true, "OK", 1},
		{"accepted v2 stays on v2", "", true, false, "FETCH_UNAVAILABLE", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var routingCalls, legacyCalls atomic.Int32
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.RequestURI() {
				case fetch.RoutingMetadataPath:
					routingCalls.Add(1)
					if test.routing == "" {
						w.WriteHeader(404)
						return
					}
					_, _ = w.Write([]byte(test.routing))
				case fetch.MetadataPath:
					legacyCalls.Add(1)
					_, _ = w.Write([]byte(`{"legacy":true}`))
				default:
					t.Error("unexpected request path", r.URL.RequestURI())
				}
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			c := fetch.Client{MobileRealm: "production", Roots: roots,
				Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{pin}}},
				DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
				},
				Validate: func([]byte, profile.Endpoint) error { return nil }}
			var got fetch.Result
			if test.prefer {
				got = c.RunRoutingMetadata(context.Background(), test.fallback)
			} else {
				got = c.RunMetadata(context.Background())
			}
			legacy := !test.prefer || test.fallback && test.routing != `{"routing_preset":{}}`
			if got.Code != test.want || routingCalls.Load() != test.wantCalls || (legacyCalls.Load() == 1) != legacy {
				t.Fatalf("result %s, v2 requests %d, v1 requests %d", got.Code, routingCalls.Load(), legacyCalls.Load())
			}
		})
	}
}

func TestReleaseMetadataDoesNotFallBack(t *testing.T) {
	for _, test := range []struct {
		name   string
		path   string
		status int
		body   string
		want   string
	}{
		{"signed feed", fetch.ReleaseMetadataPath, 200, `{"v":1}`, "OK"},
		{"missing feed", fetch.ReleaseMetadataPath, 404, "", "FETCH_UNAVAILABLE"},
		{"invalid bundle", fetch.ReleaseMetadataPath, 200, `{"routing_preset":null}`, "FETCH_UNAVAILABLE"},
		{"signed recovery feed", fetch.RecoveryReleaseMetadataPath, 200, `{"v":1}`, "OK"},
		{"missing recovery feed", fetch.RecoveryReleaseMetadataPath, 404, "", "FETCH_UNAVAILABLE"},
		{"invalid recovery bundle", fetch.RecoveryReleaseMetadataPath, 200, `{"routing_preset":null}`, "FETCH_UNAVAILABLE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.URL.RequestURI() != test.path {
					t.Error("release metadata requested a different path", r.URL.RequestURI())
				}
				for _, name := range []string{"Authorization", "DPoP", "Cookie", "Idempotency-Key"} {
					if r.Header.Get(name) != "" {
						t.Error("release metadata sent credential header", name)
					}
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			client := fetch.Client{MobileRealm: "production", Roots: roots,
				Edges: []fetch.Edge{{ID: "release", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{pin}}},
				DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
				},
				Validate: func([]byte, profile.Endpoint) error { return nil }}
			run := client.RunReleaseMetadata
			if test.path == fetch.RecoveryReleaseMetadataPath {
				run = client.RunRecoveryReleaseMetadata
			}
			result := run(context.Background())
			if result.Code != test.want || calls.Load() != 1 {
				t.Fatalf("got result %s after %d requests", result.Code, calls.Load())
			}
		})
	}
}
