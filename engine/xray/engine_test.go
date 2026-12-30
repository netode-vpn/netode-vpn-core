//go:build engine_xray

package xray

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"
	"netode.local/netcore/common/routing"
	"netode.local/netcore/engine"
)

func baseNeutralCfg(ob engine.OutboundSpec) engine.NeutralConfig {
	return engine.NeutralConfig{
		ProfileKind: "account",
		ProfileID:   "test-xray",
		Outbound:    ob,
		DNS:         routing.DefaultNeutralDNS(),
		Routing:     routing.DefaultRussianDirectRouting(),
		MTU:         1400,
		AllowLAN:    false,
		StrictMode:  false,
		TunAddress:  "100.72.10.1/30",
	}
}

func TestXrayEngineRegisteredCapsAndShadowTLSSkip(t *testing.T) {
	eng, err := engine.ByName("xray")
	if err != nil {
		t.Fatalf("engine.ByName(xray) failed: %v", err)
	}
	caps := eng.Caps()
	if caps.Name != "xray" || caps.License != "MPL-2.0" || !caps.SupportsFakeIP || !caps.SupportsGVisor || caps.SupportsShadowTLS || !caps.SupportsWireGuard {
		t.Fatalf("unexpected xray caps: %+v", caps)
	}
	if caps.SupportsProtocol(engine.ProtocolShadowTLSv3) {
		t.Fatal("xray must report SupportsShadowTLS == false and omit shadowtls-v3")
	}

	// ShadowTLS v3 must gracefully return ErrUnsupportedProtocol per D5.
	stlsCfg := baseNeutralCfg(engine.OutboundSpec{
		Tag: "proxy", Protocol: engine.ProtocolShadowTLSv3, Server: "192.0.2.10", Port: 8443,
		ShadowTLS: &engine.ShadowTLSSpec{
			Version: 3, Password: "outer", ServerName: "www.microsoft.com",
			InnerProtocol: "trojan", InnerPassword: "inner",
		},
	})
	if _, err := eng.ComposeConfig(stlsCfg); !errors.Is(err, engine.ErrUnsupportedProtocol) {
		t.Fatalf("expected ErrUnsupportedProtocol for shadowtls-v3, got %v", err)
	}
	if _, err := eng.DialOutbound(context.Background(), stlsCfg.Outbound, "192.0.2.1:443", nil); !errors.Is(err, engine.ErrUnsupportedProtocol) {
		t.Fatalf("expected ErrUnsupportedProtocol on DialOutbound for shadowtls-v3, got %v", err)
	}
}

func TestXrayComposeConfigAllProtocolsLoadIntoRealCore(t *testing.T) {
	eng := New()
	const uuid = "00112233-4455-6677-8899-aabbccddeeff"
	realityPub := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	wgPriv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32))
	wgPub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

	cases := []struct {
		name string
		spec engine.OutboundSpec
	}{
		{
			name: "vless-reality-tcp",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolVLESSRealityTCP, Server: "192.0.2.10", Port: 443,
				VLESS: &engine.VLESSSpec{UUID: uuid, Flow: "xtls-rprx-vision"},
				TLS: &engine.TLSSpec{
					Enabled: true, ServerName: "www.microsoft.com", Fingerprint: "chrome",
					Reality: &engine.RealitySpec{PublicKey: realityPub, ShortID: "abcd", SpiderX: "/"},
				},
			},
		},
		{
			name: "vless-reality-xhttp",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolVLESSRealityXHTTP, Server: "192.0.2.10", Port: 443,
				VLESS: &engine.VLESSSpec{UUID: uuid},
				TLS: &engine.TLSSpec{
					Enabled: true, ServerName: "www.microsoft.com", Fingerprint: "chrome",
					Reality: &engine.RealitySpec{PublicKey: realityPub, ShortID: "abcd"},
				},
				Transport: &engine.TransportSpec{Type: engine.TransportXHTTP, Path: "/assets/app.js", Mode: "stream-one"},
			},
		},
		{
			name: "hysteria2-salamander",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolHysteria2, Server: "192.0.2.10", Port: 443,
				Hysteria2: &engine.Hysteria2Spec{
					Password: "hy2-password", ServerName: "nl4.example.com",
					ObfsType: "salamander", ObfsPassword: "obfs-password",
					UpMbps: 50, DownMbps: 200, ALPN: []string{"h3"},
				},
			},
		},
		{
			name: "trojan-grpc",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolTrojan, Server: "de.example.com", Port: 443,
				Trojan:    &engine.TrojanSpec{Password: "trojan-secret"},
				TLS:       &engine.TLSSpec{Enabled: true, ServerName: "de.example.com", ALPN: []string{"h2"}},
				Transport: &engine.TransportSpec{Type: engine.TransportGRPC, ServiceName: "tun"},
			},
		},
		{
			name: "vless-ws",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolVLESS, Server: "nl.example.com", Port: 443,
				VLESS:     &engine.VLESSSpec{UUID: uuid},
				TLS:       &engine.TLSSpec{Enabled: true, ServerName: "nl.example.com", Fingerprint: "firefox"},
				Transport: &engine.TransportSpec{Type: engine.TransportWS, Path: "/ws", Host: "cdn.example.com"},
			},
		},
		{
			name: "vmess-httpupgrade",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolVMess, Server: "fr.example.com", Port: 443,
				VMess:     &engine.VMessSpec{UUID: uuid, Security: "auto"},
				TLS:       &engine.TLSSpec{Enabled: true, ServerName: "fr.example.com"},
				Transport: &engine.TransportSpec{Type: engine.TransportHTTPUpgrade, Path: "/up", Host: "fr.example.com"},
			},
		},
		{
			name: "shadowsocks",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolShadowsocks, Server: "192.0.2.20", Port: 8388,
				Shadowsocks: &engine.ShadowsocksSpec{Method: "aes-256-gcm", Password: "ss-password"},
			},
		},
		{
			name: "wireguard",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolWireGuard, Server: "192.0.2.30", Port: 51820,
				WireGuard: &engine.WireGuardSpec{
					PrivateKey: wgPriv, PeerPublicKey: wgPub,
					LocalAddress: []string{"10.7.0.2/32"}, Reserved: []uint8{1, 2, 3}, MTU: 1380,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := eng.ComposeConfig(baseNeutralCfg(tc.spec))
			if err != nil {
				t.Fatalf("ComposeConfig(%s) failed: %v", tc.name, err)
			}
			cfgStr := string(raw)

			// Verify strict sanitizer invariants.
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			if _, hasAPI := doc["api"]; hasAPI {
				t.Fatalf("%s: api section present", tc.name)
			}
			if _, hasRev := doc["reverse"]; hasRev {
				t.Fatalf("%s: reverse section present", tc.name)
			}
			if inbounds := doc["inbounds"].([]any); len(inbounds) != 0 {
				t.Fatalf("%s: expected 0 external inbounds, got %d", tc.name, len(inbounds))
			}
			if !strings.Contains(cfgStr, engine.DefaultFakeIPv4Range) {
				t.Fatalf("%s: missing FakeIP 198.18.0.0/15", tc.name)
			}
			if !strings.Contains(cfgStr, `"domain:gosuslugi.ru"`) {
				t.Fatalf("%s: missing embedded RU direct preset", tc.name)
			}
			if !strings.Contains(cfgStr, `"::/0"`) {
				t.Fatalf("%s: missing IPv6 reject rule", tc.name)
			}

			// Actually parse and instantiate Xray-core with the generated config!
			pbCfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("serial.LoadJSONConfig(%s) failed: %v\nconfig=%s", tc.name, err, cfgStr)
			}
			inst, err := core.New(pbCfg)
			if err != nil {
				t.Fatalf("core.New(%s) failed: %v", tc.name, err)
			}
			defer inst.Close()

			// Test in-process FakeDNS query/recovery on the real Xray instance!
			if tc.name == "vless-reality-tcp" {
				if err := inst.Start(); err != nil {
					t.Fatalf("inst.Start failed: %v", err)
				}
				h := &xrayTunHandler{instance: inst, rejectIPv6: true}
				q := new(dns.Msg)
				q.SetQuestion("www.youtube.com.", dns.TypeA)
				rawQ, _ := q.Pack()
				rawResp, err := h.HandleDNS(context.Background(), rawQ)
				if err != nil {
					t.Fatalf("HandleDNS A failed: %v", err)
				}
				resp := new(dns.Msg)
				if err := resp.Unpack(rawResp); err != nil || len(resp.Answer) == 0 {
					t.Fatalf("expected FakeIP A answer, got %+v err=%v", resp, err)
				}
				aRec, ok := resp.Answer[0].(*dns.A)
				if !ok {
					t.Fatalf("expected *dns.A record, got %T", resp.Answer[0])
				}
				ip, _ := netip.ParseAddr(aRec.A.String())
				if !netip.MustParsePrefix(engine.DefaultFakeIPv4Range).Contains(ip) {
					t.Fatalf("FakeIP %s outside 198.18.0.0/15", ip)
				}
				// Verify reverse FakeIP -> domain recovery!
				addr, _, err := h.resolveTarget(ip.String() + ":443")
				if err != nil || addr.Domain() != "www.youtube.com" {
					t.Fatalf("FakeIP reverse recovery failed: addr=%v err=%v", addr, err)
				}
			}
		})
	}
}

type fakePhysicalHooks struct {
	protected atomic.Int32
	resolved  atomic.Int32
	ips       []string
}

func (h *fakePhysicalHooks) ProtectFD(int32) error            { h.protected.Add(1); return nil }
func (h *fakePhysicalHooks) BindCurrentFD(int32) error        { return nil }
func (h *fakePhysicalHooks) SystemCertificatesPEM() string    { return "" }
func (h *fakePhysicalHooks) OnStageChanged(engine.ConnectStage) {}
func (h *fakePhysicalHooks) ResolveHost(string) ([]string, error) {
	h.resolved.Add(1)
	return h.ips, nil
}

func TestXrayProtectedSystemDialerResolvesPhysicallyAndBlocksFakeIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_, _ = conn.Write([]byte("OK"))
			_ = conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	// 1) Physical resolver returns FakeIP first, then real loopback IP; dialer must skip FakeIP and dial 127.0.0.1.
	hooks := &fakePhysicalHooks{ips: []string{"198.18.39.14", "127.0.0.1"}}
	installGlobalProtectController(hooks, true)
	defer clearTunnelProtectController()

	conn, err := internet.DialSystem(context.Background(), xnet.TCPDestination(xnet.DomainAddress("proxy.invalid"), xnet.Port(port)), nil)
	if err != nil {
		t.Fatalf("DialSystem through HostResolver failed: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, 2)
	if _, err := conn.Read(buf); err != nil || string(buf) != "OK" {
		t.Fatalf("unexpected payload %q err=%v", string(buf), err)
	}
	if hooks.resolved.Load() == 0 {
		t.Fatal("expected HostResolver.ResolveHost to be called for domain destination")
	}
	if hooks.protected.Load() == 0 {
		t.Fatal("expected ProtectFD to be called on dialed TCP socket")
	}

	// 2) Direct FakeIP destination must always be refused (never loops into physical interface).
	if _, err := internet.DialSystem(context.Background(), xnet.TCPDestination(xnet.ParseAddress("198.18.39.14"), 443), nil); err == nil {
		t.Fatal("expected direct FakeIP dial to be rejected")
	}

	// 3) Resolver returning ONLY FakeIP must be refused.
	onlyFake := &fakePhysicalHooks{ips: []string{"198.18.39.14"}}
	installGlobalProtectController(onlyFake, true)
	if _, err := internet.DialSystem(context.Background(), xnet.TCPDestination(xnet.DomainAddress("poisoned.invalid"), 443), nil); err == nil {
		t.Fatal("expected FakeIP-only HostResolver output to be rejected")
	}

	// 4) UDP dial must also resolve via HostResolver and protect socket.
	installGlobalProtectController(hooks, true)
	udpConn, err := internet.DialSystem(context.Background(), xnet.UDPDestination(xnet.DomainAddress("udp-proxy.invalid"), 51820), nil)
	if err != nil {
		t.Fatalf("UDP DialSystem through HostResolver failed: %v", err)
	}
	defer udpConn.Close()
	if !strings.HasPrefix(udpConn.RemoteAddr().String(), "127.0.0.1:") {
		t.Fatalf("expected UDP dest 127.0.0.1:51820, got %s", udpConn.RemoteAddr().String())
	}
}

func TestXrayComposeConfigOptInLanProxyLoadsIntoCore(t *testing.T) {
	eng := New()
	cfg := baseNeutralCfg(engine.OutboundSpec{
		Tag: "proxy", Protocol: engine.ProtocolShadowsocks, Server: "192.0.2.20", Port: 8388,
		Shadowsocks: &engine.ShadowsocksSpec{Method: "aes-256-gcm", Password: "ss-password"},
	})
	cfg.LanProxy = &engine.LanProxySpec{Enabled: true, Port: 10808}
	raw, err := eng.ComposeConfig(cfg)
	if err != nil {
		t.Fatalf("ComposeConfig with LanProxy failed: %v", err)
	}
	var doc struct {
		Inbounds []map[string]any `json:"inbounds"`
		Routing  struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Inbounds) != 2 || doc.Inbounds[0]["protocol"] != "socks" || doc.Inbounds[0]["port"] != float64(10808) ||
		doc.Inbounds[1]["protocol"] != "http" || doc.Inbounds[1]["port"] != float64(10809) {
		t.Fatalf("unexpected xray lan proxy inbounds: %+v", doc.Inbounds)
	}
	// Verify real Xray-core parses and initializes the socks + http inbounds and ACL routing rules.
	pbCfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("serial.LoadJSONConfig failed: %v\nconfig=%s", err, string(raw))
	}
	inst, err := core.New(pbCfg)
	if err != nil {
		t.Fatalf("core.New with LAN proxy failed: %v", err)
	}
	defer inst.Close()

	// Edge case: port 65535 uses 65534 for secondary HTTP inbound.
	cfg.LanProxy.Port = 65535
	rawEdge, err := eng.ComposeConfig(cfg)
	if err != nil {
		t.Fatalf("ComposeConfig port 65535 failed: %v", err)
	}
	if !strings.Contains(string(rawEdge), `"port":65534`) {
		t.Fatalf("expected fallback HTTP port 65534 for SOCKS port 65535: %s", string(rawEdge))
	}

	// Privileged port must be rejected.
	cfg.LanProxy.Port = 80
	if _, err := eng.ComposeConfig(cfg); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for port 80, got %v", err)
	}
}
