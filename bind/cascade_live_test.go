package netapi

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netode.local/netcore/engine"
)

// extractClientHelloSNI parses a TLS ClientHello record to extract the SNI hostname,
// mirroring production nginx stream ssl_preread_server_name cascade routing.
func extractClientHelloSNI(buf []byte) string {
	if len(buf) < 5 || buf[0] != 0x16 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	if len(buf) < 5+recLen || recLen < 42 {
		return ""
	}
	p := buf[5 : 5+recLen]
	if p[0] != 0x01 { // ClientHello
		return ""
	}
	pos := 4 + 2 + 32 // handshake hdr + version + random
	if pos >= len(p) {
		return ""
	}
	sessLen := int(p[pos])
	pos += 1 + sessLen
	if pos+2 > len(p) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(p) {
		return ""
	}
	compLen := int(p[pos])
	pos += 1 + compLen
	if pos+2 > len(p) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(p) {
		end = len(p)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(p[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(p[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			listEnd := pos + 2 + int(binary.BigEndian.Uint16(p[pos:pos+2]))
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			q := pos + 2
			for q+3 <= listEnd {
				nameType := p[q]
				nameLen := int(binary.BigEndian.Uint16(p[q+1 : q+3]))
				q += 3
				if q+nameLen > listEnd {
					break
				}
				if nameType == 0 {
					return strings.ToLower(string(p[q : q+nameLen]))
				}
				q += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

func startLocalDecoyTLS(t *testing.T, dnsNames []string) (int, func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("decoy-ok"))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }
}

func startLocalCascadeRelay(t *testing.T, sniRoutes map[string]string) (int, *atomic.Int64, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var bytesRelayed atomic.Int64
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				peek := make([]byte, 4096)
				n, err := c.Read(peek)
				if err != nil || n == 0 {
					return
				}
				_ = c.SetReadDeadline(time.Time{})
				sni := extractClientHelloSNI(peek[:n])
				target, ok := sniRoutes[sni]
				if !ok {
					return
				}
				upstream, err := net.DialTimeout("tcp", target, 3*time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				if _, err := upstream.Write(peek[:n]); err != nil {
					return
				}
				bytesRelayed.Add(int64(n))
				done := make(chan struct{}, 2)
				go func() {
					k, _ := io.Copy(upstream, c)
					bytesRelayed.Add(k)
					done <- struct{}{}
				}()
				go func() {
					k, _ := io.Copy(c, upstream)
					bytesRelayed.Add(k)
					done <- struct{}{}
				}()
				<-done
			}(client)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &bytesRelayed, func() { _ = ln.Close() }
}

func reserveTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func generateRealityKeypair(t *testing.T, singboxBin string) (priv, pub string) {
	t.Helper()
	out, err := exec.Command(singboxBin, "generate", "reality-keypair").CombinedOutput()
	if err != nil {
		t.Fatalf("reality-keypair failed: %v\n%s", err, string(out))
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PrivateKey:") {
			priv = strings.TrimSpace(strings.TrimPrefix(line, "PrivateKey:"))
		} else if strings.HasPrefix(line, "PublicKey:") {
			pub = strings.TrimSpace(strings.TrimPrefix(line, "PublicKey:"))
		}
	}
	if priv == "" || pub == "" {
		t.Fatalf("failed to parse reality-keypair output: %s", string(out))
	}
	return priv, pub
}

func TestLiveCascadeTrafficThroughActiveEngine(t *testing.T) {
	singboxBin := strings.TrimSpace(os.Getenv("NETODE_LIVE_SINGBOX_BIN"))
	if singboxBin == "" {
		t.Skip("Set NETODE_LIVE_SINGBOX_BIN to run live cascade traffic E2E test")
	}
	engName := EngineName()
	eng, err := engine.ByName(engName)
	if err != nil {
		t.Fatalf("engine.ByName(%q) failed: %v", engName, err)
	}

	// 1. Target HTTP echo server behind the exit node
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	echoSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "NETODE_CASCADE_LIVE_OK:%s:%s", engName, r.URL.Path)
		}),
	}
	go func() { _ = echoSrv.Serve(echoLn) }()
	defer echoSrv.Close()

	// 2. Local TLS 1.3 decoy server for Reality; real TLS 1.3 decoy (www.bing.com:443) for ShadowTLS v3 cert verification
	const (
		sniTCP   = "tcp.netode.local"
		sniXHTTP = "cdn.netode.local"
		sniSTLS  = "www.bing.com"
	)
	decoyPort, stopDecoy := startLocalDecoyTLS(t, []string{sniTCP, sniXHTTP})
	defer stopDecoy()

	// 3. Generate Reality X25519 keypair and Shadowsocks-2022 iPSK/uPSK
	privKey, pubKey := generateRealityKeypair(t, singboxBin)
	const (
		testUUID   = "11223344-5566-7788-99aa-bbccddeeff00"
		shortID    = "00112233"
		stPassword = "shadowtls-live-test-password"
	)
	ipskBytes := make([]byte, 16)
	upskBytes := make([]byte, 16)
	_, _ = rand.Read(ipskBytes)
	_, _ = rand.Read(upskBytes)
	ipsk := base64.StdEncoding.EncodeToString(ipskBytes)
	upsk := base64.StdEncoding.EncodeToString(upskBytes)

	portTCP := reserveTCPPort(t)
	portXHTTP := reserveTCPPort(t)
	portSTLS := reserveTCPPort(t)
	portSS := reserveTCPPort(t)

	// 4. Launch real production-parity sing-box exit server
	serverCfg := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{
			map[string]any{
				"type":        "vless",
				"tag":         "VLESS_REALITY_TCP",
				"listen":      "127.0.0.1",
				"listen_port": portTCP,
				"users": []any{
					map[string]any{"uuid": testUUID, "flow": "xtls-rprx-vision"},
				},
				"tls": map[string]any{
					"enabled":     true,
					"server_name": sniTCP,
					"reality": map[string]any{
						"enabled":     true,
						"handshake":   map[string]any{"server": "127.0.0.1", "server_port": decoyPort},
						"private_key": privKey,
						"short_id":    []string{shortID},
					},
				},
			},
			map[string]any{
				"type":        "vless",
				"tag":         "VLESS_REALITY_XHTTP",
				"listen":      "127.0.0.1",
				"listen_port": portXHTTP,
				"users": []any{
					map[string]any{"uuid": testUUID},
				},
				"tls": map[string]any{
					"enabled":     true,
					"server_name": sniXHTTP,
					"reality": map[string]any{
						"enabled":     true,
						"handshake":   map[string]any{"server": "127.0.0.1", "server_port": decoyPort},
						"private_key": privKey,
						"short_id":    []string{shortID},
					},
				},
				"transport": map[string]any{
					"type": "http",
					"host": []string{sniXHTTP},
					"path": "/assets/app.js",
				},
			},
			map[string]any{
				"type":        "shadowtls",
				"tag":         "SHADOWTLS_V3",
				"listen":      "127.0.0.1",
				"listen_port": portSTLS,
				"version":     3,
				"users": []any{
					map[string]any{"name": "qa", "password": stPassword},
				},
				"handshake": map[string]any{
					"server":      sniSTLS,
					"server_port": 443,
				},
				"strict_mode": true,
				"detour":      "SHADOWTLS_SS",
			},
			map[string]any{
				"type":        "shadowsocks",
				"tag":         "SHADOWTLS_SS",
				"listen":      "127.0.0.1",
				"listen_port": portSS,
				"method":      "2022-blake3-aes-128-gcm",
				"password":    ipsk,
				"users": []any{
					map[string]any{"name": "qa", "password": upsk},
				},
				"multiplex": map[string]any{
					"enabled": true,
				},
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
	}

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "exit-server.json")
	cfgRaw, err := json.MarshalIndent(serverCfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(singboxBin, "run", "-c", cfgPath)
	stderrPipe, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start sing-box server: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	go func() {
		if stderrPipe != nil {
			b, _ := io.ReadAll(stderrPipe)
			if len(b) > 0 {
				t.Logf("sing-box server stderr:\n%s", string(b))
			}
		}
	}()

	// Wait for exit server ports to listen
	for _, p := range []int{portTCP, portXHTTP, portSTLS} {
		deadline := time.Now().Add(5 * time.Second)
		for {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 150*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("sing-box exit port %d did not start", p)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// 5. Start local TCP SNI cascade relay on a single ingress port (mirrors nginx stream ssl_preread)
	relayPort, bytesRelayed, stopRelay := startLocalCascadeRelay(t, map[string]string{
		sniTCP:   fmt.Sprintf("127.0.0.1:%d", portTCP),
		sniXHTTP: fmt.Sprintf("127.0.0.1:%d", portXHTTP),
		sniSTLS:  fmt.Sprintf("127.0.0.1:%d", portSTLS),
	})
	defer stopRelay()

	cases := []struct {
		name string
		spec engine.OutboundSpec
	}{
		{
			name: "cascade-vless-reality-tcp",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolVLESSRealityTCP,
				Server: "127.0.0.1", Port: uint16(relayPort),
				VLESS: &engine.VLESSSpec{UUID: testUUID, Flow: "xtls-rprx-vision"},
				TLS: &engine.TLSSpec{
					Enabled: true, ServerName: sniTCP, Fingerprint: "firefox",
					Reality: &engine.RealitySpec{PublicKey: pubKey, ShortID: shortID},
				},
			},
		},
		{
			name: "cascade-vless-reality-xhttp",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolVLESSRealityXHTTP,
				Server: "127.0.0.1", Port: uint16(relayPort),
				VLESS: &engine.VLESSSpec{UUID: testUUID},
				TLS: &engine.TLSSpec{
					Enabled: true, ServerName: sniXHTTP, Fingerprint: "firefox",
					Reality: &engine.RealitySpec{PublicKey: pubKey, ShortID: shortID},
				},
				Transport: &engine.TransportSpec{
					Type: engine.TransportXHTTP,
					Host: sniXHTTP,
					Path: "/assets/app.js",
					Mode: "stream-one",
				},
			},
		},
	}
	if eng.Caps().SupportsShadowTLS {
		cases = append(cases, struct {
			name string
			spec engine.OutboundSpec
		}{
			name: "cascade-shadowtls-v3-ss2022-h2mux",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolShadowTLSv3,
				Server: "127.0.0.1", Port: uint16(relayPort),
				ShadowTLS: &engine.ShadowTLSSpec{
					Version:       3,
					Password:      stPassword,
					ServerName:    sniSTLS,
					InnerProtocol: "shadowsocks",
					InnerMethod:   "2022-blake3-aes-128-gcm",
					InnerPassword: ipsk + ":" + upsk,
				},
			},
		})
	}

	targetAddr := fmt.Sprintf("127.0.0.1:%d", echoPort)
	for _, tc := range cases {
		t.Run(engName+"/"+tc.name, func(t *testing.T) {
			beforeBytes := bytesRelayed.Load()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			conn, err := eng.DialOutbound(ctx, tc.spec, targetAddr, nil)
			if err != nil {
				t.Fatalf("DialOutbound through cascade failed: %v", err)
			}
			defer conn.Close()

			reqPath := "/probe/" + tc.name
			reqStr := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", reqPath, echoPort)
			if _, err := io.WriteString(conn, reqStr); err != nil {
				t.Fatalf("write HTTP request failed: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("read HTTP response failed: %v", err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read HTTP body failed: %v", err)
			}
			want := fmt.Sprintf("NETODE_CASCADE_LIVE_OK:%s:%s", engName, reqPath)
			if resp.StatusCode != 200 || string(body) != want {
				t.Fatalf("unexpected HTTP response: status=%d body=%q want=%q", resp.StatusCode, string(body), want)
			}
			deltaBytes := bytesRelayed.Load() - beforeBytes
			if deltaBytes <= 0 {
				t.Fatalf("expected >0 bytes relayed through cascade, got %d", deltaBytes)
			}
			t.Logf("LIVE_TRAFFIC_PASS engine=%s proto=%s status=200 cascade_bytes=%d body=%s", engName, tc.name, deltaBytes, string(body))
		})
	}
}
