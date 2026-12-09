package fetch_test

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"testing"
)

func TestCurrentProbeComparisonKeepsFailureAndUsesSameNodeAndOrigin(t *testing.T) {
	s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != fetch.ProbePath || r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "" {
			t.Error("unexpected diagnostic request")
		}
		raw := make([]byte, fetch.ProbeSize)
		for i := range raw {
			raw[i] = byte(i % 251)
		}
		_, _ = w.Write(raw)
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	var originalTargets, freshTargets []string
	c := fetch.Client{Roots: roots, Nodes: []profile.Endpoint{node()}, Edges: []fetch.Edge{{ID: "edge", ServerName: "api.example", Addresses: []string{"192.0.2.1"}, Pins: []string{pin}}},
		Dial: func(_ context.Context, n profile.Endpoint, target string) (net.Conn, error) {
			originalTargets = append(originalTargets, target)
			client, peer := net.Pipe()
			go func() {
				defer peer.Close()
				var header [5]byte
				if _, err := io.ReadFull(peer, header[:]); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, peer, int64(binary.BigEndian.Uint16(header[3:]))); err != nil {
					return
				}
				_, _ = peer.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
			}()
			return client, nil
		}}
	prior := c.ProbeServers(context.Background(), false, false)[0]
	if prior.Code != "UNAVAILABLE" || prior.Attempts[0].Diagnostic.Stage != "TLS" || prior.Attempts[0].Diagnostic.Failure != "HTTP_IN_TLS" {
		t.Fatal("TLS fault not captured", prior)
	}
	c.Dial = func(ctx context.Context, n profile.Endpoint, target string) (net.Conn, error) {
		if n.ID != node().ID || target != "192.0.2.1:443" {
			t.Error("comparison changed approved node/target")
		}
		freshTargets = append(freshTargets, target)
		return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
	}
	c.DirectDial = func(context.Context, string) (net.Conn, error) { t.Fatal("direct bypass"); return nil, nil }
	got := c.CompareFailedCurrent(context.Background(), node().ID, prior)
	if got.Code != "UNAVAILABLE" || got.ComparisonCode != "OK" || len(got.Attempts) != 1 || len(got.ComparisonAttempts) != 1 || got.Milliseconds != 0 || got.BytesPerSecond != 0 {
		t.Fatal("comparison replaced real VPN failure", got)
	}
	if len(originalTargets) != 1 || len(freshTargets) != 1 || originalTargets[0] != freshTargets[0] {
		t.Fatal("wire budget or target changed")
	}
	_ = c.CompareFailedCurrent(context.Background(), node().ID, got)
	if len(freshTargets) != 1 {
		t.Fatal("completed comparison ran twice")
	}
	for _, fault := range []string{"success", "rate-limit", "budget-spent", "wrong-node", "wrong-origin", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			candidate := prior
			candidate.Attempts = append([]fetch.Attempt(nil), prior.Attempts...)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "success":
				candidate.Code = "OK"
			case "rate-limit":
				candidate.Code = "RATE_LIMITED"
			case "budget-spent":
				candidate.Attempts = append(candidate.Attempts, candidate.Attempts[0])
			case "wrong-node":
				candidate.EndpointID = "another"
			case "wrong-origin":
				candidate.Attempts[0].EdgeID = "another"
			case "cancelled":
				cancel()
			}
			_ = c.CompareFailedCurrent(ctx, node().ID, candidate)
			if len(freshTargets) != 1 {
				t.Fatal("comparison ignored eligibility or cancellation")
			}
		})
	}
}
