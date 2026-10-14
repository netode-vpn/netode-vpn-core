package fetch_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/internal/labfixture"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func server(t *testing.T, name string, handler http.HandlerFunc) (*httptest.Server, *x509.Certificate, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return s, cert, base64.RawURLEncoding.EncodeToString(sum[:])
}
func node() profile.Endpoint {
	return labfixture.Bundle(time.Now(), labfixture.Endpoint()).Endpoints[0]
}
func TestSignedResponseWinsAcrossIndependentTLSOrigins(t *testing.T) {
	now := time.Now().UTC()
	sample := cache.Sample{Wall: now.Unix(), Elapsed: 1000, Boot: 1}
	install := func(state []byte, op string, body []byte) []byte {
		t.Helper()
		r, err := cache.Apply(state, labfixture.Request("install", op, map[string]any{"envelope": json.RawMessage(body)}), labfixture.Root(), labfixture.Scope(), sample)
		if err != nil {
			t.Fatal(err)
		}
		return r.State
	}
	state := install(nil, "install_trust", labfixture.Delegation(now, 1, nil))
	accepted := labfixture.Profile(now, 10, labfixture.Bundle(now, labfixture.Endpoint()), labfixture.Scope())
	state = install(state, "install_profile", accepted)
	candidate := labfixture.Profile(now, 11, labfixture.Bundle(now, labfixture.Endpoint()), labfixture.Scope())
	var primaryRequests, backupRequests atomic.Int32
	primary, ca1, pin1 := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		primaryRequests.Add(1)
		if r.URL.Path != "/api/m/v1/profile" || r.Header.Get("Authorization") != "Bearer lab-read-token" {
			t.Error("wrong typed request")
		}
		_, _ = w.Write([]byte(`{"unsigned":"profile"}`))
	})
	backup, ca2, pin2 := server(t, "backup.example", func(w http.ResponseWriter, r *http.Request) { backupRequests.Add(1); _, _ = w.Write(candidate) })
	roots := x509.NewCertPool()
	roots.AddCert(ca1)
	roots.AddCert(ca2)
	endpoints := map[string]string{"192.0.2.30:443": primary.Listener.Addr().String(), "192.0.2.31:443": backup.Listener.Addr().String()}
	client := fetch.Client{Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "primary", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{pin1}}, {ID: "backup", ServerName: "backup.example", Addresses: []string{"192.0.2.31"}, Pins: []string{pin2}}}, Dial: func(ctx context.Context, n profile.Endpoint, address string) (net.Conn, error) {
		if n.ID != "lab-node" || endpoints[address] == "" {
			t.Fatal("unexpected direct/destination dial")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", endpoints[address])
	}, Validate: func(body []byte, _ profile.Endpoint) error {
		_, err := cache.Apply(state, labfixture.Request("verify", "install_profile", map[string]any{"envelope": json.RawMessage(body)}), labfixture.Root(), labfixture.Scope(), sample)
		return err
	}}
	result := client.Run(context.Background(), fetch.Params{Operation: "profile", Bearer: "lab-read-token"})
	if result.Code != "OK" || result.EdgeID != "backup" || len(result.Attempts) != 2 || result.Attempts[0].Code != "FETCH_RESPONSE_REJECTED" || primaryRequests.Load() != 1 || backupRequests.Load() != 1 {
		t.Fatalf("invalid failover: %+v", result.Attempts)
	}
	var saved cache.State
	_ = json.Unmarshal(state, &saved)
	if saved.Profile.FreshAt != sample.Wall {
		t.Fatal("preview modified cache")
	}
	committed := install(state, "install_profile", result.Body)
	_ = json.Unmarshal(committed, &saved)
	if saved.Checkpoints[0].Sequence != 11 {
		t.Fatal("verified backup was not accepted")
	}
}
func TestAuthRateLimitAndRedirectAreNotBlindlyRetried(t *testing.T) {
	for _, status := range []int{401, 403, 429, 302} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var requests atomic.Int32
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Location", "https://127.0.0.1/private")
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(status)
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			client := fetch.Client{Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "primary", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{pin}}, {ID: "backup", ServerName: "api.example", Addresses: []string{"192.0.2.31"}, Pins: []string{pin}}}, Dial: func(ctx context.Context, _ profile.Endpoint, address string) (net.Conn, error) {
				if !strings.HasPrefix(address, "192.0.2.") {
					t.Fatal("redirect escaped")
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			}, Validate: func([]byte, profile.Endpoint) error { return nil }}
			result := client.Run(context.Background(), fetch.Params{Operation: "health"})
			expected := 1
			if status == 302 {
				expected = 2
			}
			if requests.Load() != int32(expected) || result.Code == "OK" {
				t.Fatal("unexpected request retry")
			}
			if status == 429 && (result.Code != "RATE_LIMITED" || result.RetryAfter != 7) {
				t.Fatal("lost Retry-After")
			}
		})
	}
}
func TestPinsLimitsAndCancellation(t *testing.T) {
	for _, kind := range []string{"pin", "oversize", "compression", "cancel_body"} {
		t.Run(kind, func(t *testing.T) {
			reached := make(chan struct{}, 1)
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				switch kind {
				case "oversize":
					_, _ = w.Write([]byte(strings.Repeat("x", 4097)))
				case "compression":
					w.Header().Set("Content-Encoding", "gzip")
					_, _ = w.Write([]byte("fake"))
				case "cancel_body":
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					reached <- struct{}{}
					<-r.Context().Done()
				default:
					_, _ = w.Write([]byte("ok"))
				}
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			if kind == "pin" {
				pin = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			}
			client := fetch.Client{Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{pin}}}, Dial: func(ctx context.Context, _ profile.Endpoint, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			}, Validate: func([]byte, profile.Endpoint) error { return nil }}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "cancel_body" {
				go func() { <-reached; cancel() }()
			}
			result := client.Run(ctx, fetch.Params{Operation: "health"})
			if result.Code == "OK" {
				t.Fatal("unsafe response accepted")
			}
			if kind == "cancel_body" && result.Code != "FETCH_CANCELLED" {
				t.Fatal("cancellation lost")
			}
		})
	}
}
func TestDestinationsAndTypedInput(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1", "100.100.100.200", "198.18.0.1", "::1", "fe80::1", "fc00::1", "::ffff:2.27.105.63", "64:ff9b::7f00:1", "2002:7f00:1::", "2001:4860::1%wlan0"} {
		if fetch.PublicIP(ip) {
			t.Errorf("unsafe IP accepted: %s", ip)
		}
	}
	for _, raw := range []string{`{"operation":"profile","bearer":""}`, `{"operation":"health","bearer":"token"}`, `{"operation":"health","bearer":"","url":"https://evil.example"}`, `{"operation":"profile","bearer":"x\r\ny"}`, `{"operation":"refresh","bearer":"token"}`} {
		if _, err := fetch.ParseParams([]byte(raw)); err == nil {
			t.Fatal("unsafe typed request accepted")
		}
	}
}
