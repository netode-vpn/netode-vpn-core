package netapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/engine"
)

type stubFetchPlatform struct {
	certs string
}

func (s stubFetchPlatform) ProtectNode(int32) error { return nil }
func (s stubFetchPlatform) Certificates() string    { return s.certs }

func makeTestCertAndServer(t *testing.T, dnsName string, handler http.Handler) (*httptest.Server, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{dnsName},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to parse test cert")
	}
	return srv, string(certPEM), pool
}

func makeProbeFixture(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func TestClassicBatchCooldownIsTwoSeconds(t *testing.T) {
	netKey := "test-cooldown-2s"
	base := time.Unix(1800000000, 0)
	classicBatchCooldownMu.Lock()
	classicBatchLastByNet[netKey] = base
	classicBatchCooldownMu.Unlock()
	t.Cleanup(func() {
		classicBatchCooldownMu.Lock()
		delete(classicBatchLastByNet, netKey)
		classicBatchCooldownMu.Unlock()
	})

	if rem := CheckClassicBatchCooldown(netKey, base.Add(500*time.Millisecond)); rem != 2 {
		t.Fatalf("expected 2s remaining at +500ms, got %d", rem)
	}
	if rem := CheckClassicBatchCooldown(netKey, base.Add(1500*time.Millisecond)); rem != 1 {
		t.Fatalf("expected 1s remaining at +1500ms, got %d", rem)
	}
	if rem := CheckClassicBatchCooldown(netKey, base.Add(2*time.Second)); rem != 0 {
		t.Fatalf("expected 0s remaining at +2s, got %d", rem)
	}
}

func TestClassicBatchProbeRunsInParallelAndReportsLiveProgress(t *testing.T) {
	_, certPEM, _ := makeTestCertAndServer(t, "backup-api.netode.xyz", http.NotFoundHandler())
	origFn := classicSpecProbeFn
	t.Cleanup(func() { classicSpecProbeFn = origFn })

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	classicSpecProbeFn = func(ctx, rootCtx context.Context, spec engine.OutboundSpec, platform FetchPlatform, roots *x509.CertPool) (string, time.Duration) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
		inFlight.Add(-1)
		return "OK", 35 * time.Millisecond
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	indices := []int{0, 1, 2, 3, 4, 5}
	specs := make([]engine.OutboundSpec, len(indices))
	for i := range specs {
		specs[i] = engine.OutboundSpec{Protocol: engine.ProtocolVLESS, Server: "198.51.100.1", Port: 443}
	}
	netKey := "test-parallel-net"
	classicBatchCooldownMu.Lock()
	delete(classicBatchLastByNet, netKey)
	classicBatchCooldownMu.Unlock()
	t.Cleanup(func() {
		classicBatchCooldownMu.Lock()
		delete(classicBatchLastByNet, netKey)
		classicBatchCooldownMu.Unlock()
	})

	sess := &ClassicBatchProbeSession{
		ctx:      ctx,
		cancel:   cancel,
		indices:  indices,
		specs:    specs,
		netKey:   netKey,
		platform: stubFetchPlatform{certs: certPEM},
	}

	done := make(chan struct{})
	var raw []byte
	var runErr error
	go func() {
		raw, runErr = sess.Run()
		close(done)
	}()

	var sawIntermediate bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c := sess.CheckedCount()
		if c > 0 && c < int32(len(indices)) {
			sawIntermediate = true
			break
		}
		select {
		case <-done:
			goto finished
		case <-time.After(10 * time.Millisecond):
		}
	}
finished:
	<-done
	if runErr != nil {
		t.Fatalf("Run failed: %v", runErr)
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected parallel execution (>=2 concurrent workers), maxInFlight=%d", maxInFlight.Load())
	}
	if maxInFlight.Load() > classicBatchMaxConcurrency {
		t.Fatalf("exceeded maxConcurrency %d: got %d", classicBatchMaxConcurrency, maxInFlight.Load())
	}
	if !sawIntermediate && sess.CheckedCount() != int32(len(indices)) {
		t.Fatalf("expected live checked count to advance, final=%d", sess.CheckedCount())
	}
	var parsed ClassicBatchProbeResult
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.State != "done" || parsed.CheckedCount != len(indices) || len(parsed.Results) != len(indices) {
		t.Fatalf("unexpected batch result: %+v", parsed)
	}
	for i, item := range parsed.Results {
		if item.Index != indices[i] || item.Code != "OK" || item.RTTMs == nil || *item.RTTMs != 35 || item.Quality != "fast" {
			t.Fatalf("unexpected item %d: %+v", i, item)
		}
	}
}

func TestExecuteLightProbeRequestUses4KRangeAndExcludesColdDialOverhead(t *testing.T) {
	var sawRange string
	srv, _, pool := makeTestCertAndServer(t, "backup-api.netode.xyz", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawRange = r.Header.Get("Range")
		time.Sleep(15 * time.Millisecond)
		if sawRange == "bytes=0-4095" {
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(makeProbeFixture(fetch.ProbeLightSize))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(makeProbeFixture(fetch.ProbeSize))
	}))

	dialDelay := 120 * time.Millisecond
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			time.Sleep(dialDelay)
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	defer transport.CloseIdleConnections()

	ok, rtt := executeLightProbeRequest(context.Background(), transport, "https://backup-api.netode.xyz"+fetch.ProbePath)
	if !ok {
		t.Fatal("expected valid 206 light probe to succeed")
	}
	if sawRange != "bytes=0-4095" {
		t.Fatalf("expected Range bytes=0-4095, got %q", sawRange)
	}
	if rtt >= dialDelay {
		t.Fatalf("expected RTT (%v) to exclude cold dial delay (%v)", rtt, dialDelay)
	}
}

func TestExecuteLightProbeRequestAcceptsFull200FallbackAndRejectsCorruptBody(t *testing.T) {
	corrupt := false
	srv, _, pool := makeTestCertAndServer(t, "backup-api.netode.xyz", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := makeProbeFixture(fetch.ProbeSize)
		if corrupt {
			body[10] ^= 0xff
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	defer transport.CloseIdleConnections()

	if ok, rtt := executeLightProbeRequest(context.Background(), transport, "https://backup-api.netode.xyz"+fetch.ProbePath); !ok || rtt <= 0 {
		t.Fatalf("expected 200 OK full probe fallback to succeed, ok=%v rtt=%v", ok, rtt)
	}
	corrupt = true
	if ok, _ := executeLightProbeRequest(context.Background(), transport, "https://backup-api.netode.xyz"+fetch.ProbePath); ok {
		t.Fatal("expected corrupt probe body to be rejected")
	}
}

func TestMeasureActiveTunnelRttFallsBackToBackupEdgeAndRespectsCancel(t *testing.T) {
	srv2, _, pool2 := makeTestCertAndServer(t, "backup-api-2.lumensys.vip", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(makeProbeFixture(fetch.ProbeLightSize))
	}))

	var attempted []string
	rtt := measureActiveTunnelRTTWithDialer(
		context.Background(),
		[]string{"backup-api.netode.xyz", "backup-api-2.lumensys.vip"},
		pool2,
		func(host string) func(context.Context, string, string) (net.Conn, error) {
			return func(ctx context.Context, network, address string) (net.Conn, error) {
				attempted = append(attempted, host)
				if host == "backup-api.netode.xyz" {
					return nil, errors.New("primary unreachable")
				}
				return (&net.Dialer{}).DialContext(ctx, network, srv2.Listener.Addr().String())
			}
		},
	)
	if rtt < 1 {
		t.Fatalf("expected positive RTT from fallback edge, got %d", rtt)
	}
	if len(attempted) != 2 || attempted[0] != "backup-api.netode.xyz" || attempted[1] != "backup-api-2.lumensys.vip" {
		t.Fatalf("unexpected dial sequence: %v", attempted)
	}

	// Cancelled context returns -1 without dialing.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := measureActiveTunnelRTTWithDialer(cancelCtx, []string{"backup-api.netode.xyz"}, pool2, func(string) func(context.Context, string, string) (net.Conn, error) {
		return func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("dial must not be called on cancelled context")
			return nil, nil
		}
	}); got != -1 {
		t.Fatalf("expected -1 on cancelled context, got %d", got)
	}
}
