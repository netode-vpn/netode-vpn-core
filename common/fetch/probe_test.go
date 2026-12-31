package fetch_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeTriesBackupOriginBeforeSecondPrimaryAddress(t *testing.T) {
	s, ca, pin := server(t, "backup.example", func(w http.ResponseWriter, r *http.Request) {
		raw := make([]byte, fetch.ProbeSize)
		for i := range raw {
			raw[i] = byte(i % 251)
		}
		_, _ = w.Write(raw)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	var targets []string
	c := fetch.Client{Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{
		{ID: "primary", ServerName: "primary.example", Addresses: []string{"192.0.2.1", "192.0.2.2"}, Pins: []string{pin}},
		{ID: "backup", ServerName: "backup.example", Addresses: []string{"192.0.2.3"}, Pins: []string{pin}},
	}, Dial: func(ctx context.Context, _ profile.Endpoint, target string) (net.Conn, error) {
		targets = append(targets, target)
		if target != "192.0.2.3:443" {
			return nil, errors.New("blocked primary origin")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
	}}
	got := c.ProbeServers(context.Background(), true, false)
	if len(got) != 1 || got[0].Code != "OK" || len(targets) != 2 || targets[1] != "192.0.2.3:443" {
		t.Fatalf("primary addresses exhausted independent-origin budget: results=%+v targets=%v", got, targets)
	}
	if len(got[0].Attempts) != 2 || got[0].Attempts[0].Diagnostic.Stage != "DIAL" || got[0].Attempts[1].Diagnostic.Stage != "COMPLETE" {
		t.Fatal("failed and successful attempts cannot be distinguished", got)
	}
}

func TestProbeUsesRealOutboundAndFullBodyNotHandshake(t *testing.T) {
	for _, fault := range []string{"ok", "freeze-16k", "freeze-32k", "truncated-body", "wrong-body", "oversize", "compressed", "redirect", "pin", "ca", "rate-limit"} {
		t.Run(fault, func(t *testing.T) {
			var requests atomic.Int32
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path != fetch.ProbePath || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("DPoP") != "" {
					t.Error("probe leaked credentials or arbitrary path")
				}
				if fault == "redirect" {
					w.Header().Set("Location", "https://other.example")
					w.WriteHeader(302)
					return
				}
				if fault == "rate-limit" {
					w.WriteHeader(429)
					return
				}
				size := fetch.ProbeSize
				if fault == "freeze-16k" || fault == "truncated-body" {
					size = 16384
				}
				if fault == "truncated-body" {
					w.Header().Set("Content-Length", strconv.Itoa(fetch.ProbeSize))
				}
				if fault == "freeze-32k" {
					size = 32768
				}
				if fault == "oversize" {
					size++
				}
				if fault == "compressed" {
					w.Header().Set("Content-Encoding", "gzip")
				}
				raw := make([]byte, size)
				for i := range raw {
					raw[i] = byte(i % 251)
				}
				if fault == "wrong-body" {
					raw[10] ^= 1
				}
				w.Write(raw)
			})
			if fault == "pin" {
				pin = strings.Repeat("A", 43)
			}
			roots := x509.NewCertPool()
			if fault != "ca" {
				roots.AddCert(ca)
			}
			count := 0
			c := fetch.Client{Roots: roots, Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.1"}, Pins: []string{pin}}}, Nodes: []profile.Endpoint{node()},
				DirectDial: func(context.Context, string) (net.Conn, error) { t.Fatal("direct scan"); return nil, nil },
				Dial: func(ctx context.Context, n profile.Endpoint, target string) (net.Conn, error) {
					count++
					if n.ID != node().ID {
						t.Error("unapproved node")
					}
					return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
				}}
			got := c.ProbeServers(context.Background(), true, false)
			if len(got) != 1 || count != 1 {
				t.Fatal(got, count)
			}
			if (got[0].Code == "OK") != (fault == "ok") {
				t.Fatal("handshake/short/wrong body accepted", got)
			}
			if fault == "ok" && (got[0].Milliseconds <= 0 || got[0].BytesPerSecond <= 0) {
				t.Fatal("measurement absent")
			}
			stages := map[string]string{"ok": "COMPLETE", "freeze-16k": "PROBE_CONTENT", "freeze-32k": "PROBE_CONTENT",
				"truncated-body": "BODY", "wrong-body": "PROBE_CONTENT", "oversize": "RESPONSE_POLICY",
				"compressed": "RESPONSE_POLICY", "redirect": "HTTP_STATUS", "pin": "TLS", "ca": "TLS", "rate-limit": "HTTP_STATUS"}
			if len(got[0].Attempts) != 1 || got[0].Attempts[0].Diagnostic == nil || got[0].Attempts[0].Diagnostic.Stage != stages[fault] {
				t.Fatal("failure stage not preserved", got[0].Attempts)
			}
			if fault == "truncated-body" && (got[0].Attempts[0].Diagnostic.BytesReceived != 16384 || got[0].Attempts[0].Diagnostic.HTTPStatus != 200) {
				t.Fatal("partial response erased from diagnostic", got[0].Attempts)
			}
			failure := map[string]string{"pin": "POLICY", "ca": "CERTIFICATE", "truncated-body": "TRUNCATED"}[fault]
			if failure == "" {
				failure = "NONE"
			}
			if got[0].Attempts[0].Diagnostic.Failure != failure {
				t.Fatal("transport cause not preserved", fault, got[0].Attempts[0].Diagnostic)
			}
		})
	}
}
func TestProbeCancellationClosesSockets(t *testing.T) {
	started := make(chan struct{}, 1)
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) { started <- struct{}{}; <-r.Context().Done() })
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	c := fetch.Client{Roots: roots, Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.1"}, Pins: []string{pin}}}, Nodes: []profile.Endpoint{node()},
		Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan []fetch.ProbeResult, 1)
	go func() { done <- c.ProbeServers(ctx, true, false) }()
	<-started
	cancel()
	select {
	case results := <-done:
		if len(results) != 0 {
			t.Fatal("cancelled result committed")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel leaked socket")
	}
}
func TestLastServerSuccessAvoidsScanningRemainingCandidates(t *testing.T) {
	var count atomic.Int32
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		raw := make([]byte, fetch.ProbeSize)
		for i := range raw {
			raw[i] = byte(i % 251)
		}
		w.Write(raw)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	second := node()
	second.ID = "second"
	c := fetch.Client{Roots: roots, Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.1"}, Pins: []string{pin}}}, Nodes: []profile.Endpoint{node(), second},
		Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		}}
	results := c.ProbeServers(context.Background(), true, true)
	if len(results) != 1 || results[0].Code != "OK" || count.Load() != 1 {
		t.Fatal("last-mode scanned unrelated hosts", results, count.Load())
	}
}

func TestProbeServersExcludesColdDialOverheadFromRTT(t *testing.T) {
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		raw := make([]byte, fetch.ProbeSize)
		for i := range raw {
			raw[i] = byte(i % 251)
		}
		_, _ = w.Write(raw)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	c := fetch.Client{
		Roots: roots,
		Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.1"}, Pins: []string{pin}}},
		Nodes: []profile.Endpoint{node()},
		Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
			// Simulate 250ms cold-start tunnel/handshake overhead before the HTTP exchange.
			time.Sleep(250 * time.Millisecond)
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		},
	}
	results := c.ProbeServers(context.Background(), false, false)
	if len(results) != 1 || results[0].Code != "OK" {
		t.Fatalf("expected OK probe result, got %+v", results)
	}
	if results[0].Milliseconds >= 200 {
		t.Fatalf("expected warm RTT excluding 250ms dial setup, got %d ms", results[0].Milliseconds)
	}
}

func TestProbeLightweightRange206ForListMode(t *testing.T) {
	var sawRange atomic.Bool
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "bytes=0-4095" {
			sawRange.Store(true)
			raw := make([]byte, fetch.ProbeLightSize)
			for i := range raw {
				raw[i] = byte(i % 251)
			}
			w.Header().Set("Content-Range", "bytes 0-4095/131072")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(raw)
			return
		}
		raw := make([]byte, fetch.ProbeSize)
		for i := range raw {
			raw[i] = byte(i % 251)
		}
		_, _ = w.Write(raw)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	c := fetch.Client{
		Roots: roots,
		Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.1"}, Pins: []string{pin}}},
		Nodes: []profile.Endpoint{node()},
		Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		},
	}
	listResults := c.ProbeServers(context.Background(), false, false)
	if len(listResults) != 1 || listResults[0].Code != "OK" || !sawRange.Load() {
		t.Fatalf("expected lightweight 206 Range probe to succeed, got results=%+v sawRange=%v", listResults, sawRange.Load())
	}

	sawRange.Store(false)
	connectResults := c.ProbeServers(context.Background(), true, false)
	if len(connectResults) != 1 || connectResults[0].Code != "OK" || sawRange.Load() {
		t.Fatalf("expected connect probe to request full 128 KiB without Range, got results=%+v sawRange=%v", connectResults, sawRange.Load())
	}
}

func TestProbeParallelConcurrencyAndOrder(t *testing.T) {
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		raw := make([]byte, fetch.ProbeLightSize)
		for i := range raw {
			raw[i] = byte(i % 251)
		}
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(raw)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	nodes := make([]profile.Endpoint, 6)
	for i := range nodes {
		n := node()
		n.ID = "node-" + strconv.Itoa(i)
		nodes[i] = n
	}
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	c := fetch.Client{
		Roots: roots,
		Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.1"}, Pins: []string{pin}}},
		Nodes: nodes,
		Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			time.Sleep(30 * time.Millisecond)
			inFlight.Add(-1)
			return conn, err
		},
	}
	started := time.Now()
	results := c.ProbeServers(context.Background(), false, false)
	elapsed := time.Since(started)
	if len(results) != 6 {
		t.Fatalf("expected 6 results, got %d", len(results))
	}
	for i, r := range results {
		if r.EndpointID != "node-"+strconv.Itoa(i) || r.Code != "OK" {
			t.Fatalf("result %d mismatch: %+v", i, r)
		}
	}
	if maxInFlight.Load() > 3 {
		t.Fatalf("expected concurrency <= 3, saw %d", maxInFlight.Load())
	}
	if elapsed >= 700*time.Millisecond {
		t.Fatalf("expected parallel execution faster than sequential (~900ms), took %v", elapsed)
	}
}

func TestProbeFallbackStopsOnFirstWorkingEndpoint(t *testing.T) {
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		raw := make([]byte, fetch.ProbeLightSize)
		for i := range raw {
			raw[i] = byte(i % 251)
		}
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(raw)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	ep1 := node()
	ep1.ID = "direct-blocked"
	ep2 := node()
	ep2.ID = "cascade-ok"
	ep3 := node()
	ep3.ID = "unused-third"
	var dialed []string
	c := fetch.Client{
		Roots: roots,
		Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.1"}, Pins: []string{pin}}},
		Nodes: []profile.Endpoint{ep1, ep2, ep3},
		Dial: func(ctx context.Context, n profile.Endpoint, _ string) (net.Conn, error) {
			dialed = append(dialed, n.ID)
			if n.ID == "direct-blocked" {
				return nil, errors.New("blocked route")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		},
	}
	results := c.ProbeServers(context.Background(), false, true)
	if len(results) != 2 || results[0].Code != "UNAVAILABLE" || results[1].EndpointID != "cascade-ok" || results[1].Code != "OK" {
		t.Fatalf("expected fallback to second endpoint and stop before third, got %+v", results)
	}
	for _, id := range dialed {
		if id == "unused-third" {
			t.Fatalf("third endpoint should not have been probed after second succeeded: %v", dialed)
		}
	}
}
