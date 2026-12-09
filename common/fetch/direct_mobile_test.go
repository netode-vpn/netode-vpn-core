package fetch_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDirectProductionLoginNonceAndNodeFallback(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(map[bool]string{false: "cold", true: "node-fallback"}[fallback], func(t *testing.T) {
			var hits, proofs, directs, tunnels atomic.Int32
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				var credentials map[string]string
				if json.NewDecoder(r.Body).Decode(&credentials) != nil || len(credentials) != 2 || credentials["email"] != "test@example.org" || credentials["password"] != "test-password" {
					t.Error("automatic login must omit subscription ID on every path/nonce retry")
				}
				hit := hits.Add(1)
				offset := int32(0)
				if fallback {
					offset = 1
				}
				if r.Header.Get("Idempotency-Key") != "abcdefghijklmnop" || r.Header.Get("DPoP") != fmt.Sprintf("proof-%d", hit+offset) {
					t.Error("operation key changed or proof reused")
				}
				if hit == 1 {
					w.Header().Set("DPoP-Nonce", "abcdefghijklmnop")
					w.WriteHeader(401)
					_, _ = w.Write([]byte(`{"v":1,"error":"use_dpop_nonce"}`))
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`))
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			dial := func(ctx context.Context, target string) (net.Conn, error) {
				if target != "192.0.2.30:443" {
					t.Error("unapproved destination")
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			}
			client := fetch.Client{MobileRealm: "production", Roots: roots, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{pin}}}, Validate: func([]byte, profile.Endpoint) error { return nil }, DirectDial: func(ctx context.Context, target string) (net.Conn, error) {
				directs.Add(1)
				if fallback {
					return nil, errors.New("direct blocked")
				}
				return dial(ctx, target)
			}}
			if fallback {
				client.Nodes = []profile.Endpoint{node()}
				client.Dial = func(ctx context.Context, _ profile.Endpoint, target string) (net.Conn, error) {
					tunnels.Add(1)
					return dial(ctx, target)
				}
			}
			r := client.RunMobile(context.Background(), fetch.MobileRequest{Operation: "password_login", Email: "test@example.org", Password: "test-password", Idempotency: "abcdefghijklmnop"}, func(_, _, _, nonce string) (string, error) {
				call := proofs.Add(1)
				if call == 2 && !fallback || call == 3 && fallback {
					if nonce != "abcdefghijklmnop" {
						t.Error("nonce lost")
					}
				}
				if call > 3 {
					t.Error("unexpected proof retry")
				}
				return fmt.Sprintf("proof-%d", call), nil
			})
			if r.Code != "OK" || hits.Load() != 2 || directs.Load() == 0 || fallback && tunnels.Load() != 2 || !fallback && r.NodeID != "" {
				t.Fatal("cold/fallback login failed", r.Code, r.Attempts)
			}
		})
	}
}

func TestDirectProductionTLSAndRealmRemainMandatory(t *testing.T) {
	var hits atomic.Int32
	s, ca, pin := server(t, "api.example", func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	for _, failure := range []string{"pin", "ca", "hostname", "realm"} {
		t.Run(failure, func(t *testing.T) {
			roots := x509.NewCertPool()
			if failure != "ca" {
				roots.AddCert(ca)
			}
			name, realm, expectedPin := "api.example", "production", pin
			if failure == "pin" {
				expectedPin = strings.Repeat("A", 43)
			}
			if failure == "hostname" {
				name = "other.example"
			}
			if failure == "realm" {
				realm = "staging"
			}
			client := fetch.Client{MobileRealm: realm, Roots: roots, Edges: []fetch.Edge{{ID: "api", ServerName: name, Addresses: []string{"192.0.2.30"}, Pins: []string{expectedPin}}}, Validate: func([]byte, profile.Endpoint) error { return nil }, DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			}}
			r := client.RunMobile(context.Background(), fetch.MobileRequest{Operation: "password_login", Email: "test@example.org", Password: "test-password", Subscription: "1", Idempotency: "abcdefghijklmnop"}, func(string, string, string, string) (string, error) { return "test-proof", nil })
			if r.Code == "OK" || hits.Load() != 0 {
				t.Fatal("credentials reached untrusted TLS/realm")
			}
		})
	}
}

func TestDirectMobileCancellationClosesHandshake(t *testing.T) {
	peerDone := make(chan struct{})
	dialed := make(chan struct{})
	client := fetch.Client{MobileRealm: "production", Roots: x509.NewCertPool(), Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{strings.Repeat("A", 43)}}}, Validate: func([]byte, profile.Endpoint) error { return nil }, DirectDial: func(context.Context, string) (net.Conn, error) {
		local, peer := net.Pipe()
		go func() { defer close(peerDone); defer peer.Close(); _, _ = io.Copy(io.Discard, peer) }()
		close(dialed)
		return local, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan fetch.Result, 1)
	go func() {
		done <- client.RunMobile(ctx, fetch.MobileRequest{Operation: "profile", Access: "test-token"}, func(string, string, string, string) (string, error) { return "test-proof", nil })
	}()
	select {
	case <-dialed:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	cancel()
	select {
	case r := <-done:
		if r.Code != "FETCH_CANCELLED" {
			t.Fatal(r.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation blocked")
	}
	select {
	case <-peerDone:
	case <-time.After(time.Second):
		t.Fatal("socket leaked")
	}
}
