//go:build engine_singbox

package singbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/experimental/libbox"
	"netode.local/netcore/common/routing"
	"netode.local/netcore/engine"
)

func baseNeutralCfg(ob engine.OutboundSpec) engine.NeutralConfig {
	return engine.NeutralConfig{
		ProfileKind: "account",
		ProfileID:   "test-profile",
		Outbound:    ob,
		DNS:         routing.DefaultNeutralDNS(),
		Routing:     routing.DefaultRussianDirectRouting(),
		MTU:         1400,
		AllowLAN:    false,
		StrictMode:  false,
		TunAddress:  "100.72.10.1/30",
	}
}

func TestSingBoxEngineRegisteredAndCaps(t *testing.T) {
	eng, err := engine.ByName("singbox")
	if err != nil {
		t.Fatalf("engine.ByName(singbox) failed: %v", err)
	}
	caps := eng.Caps()
	if caps.Name != "singbox" || !caps.SupportsFakeIP || !caps.SupportsGVisor || !caps.SupportsShadowTLS || !caps.SupportsWireGuard {
		t.Fatalf("unexpected caps: %+v", caps)
	}
	if !caps.SupportsProtocol(engine.ProtocolVLESSRealityTCP) ||
		!caps.SupportsProtocol(engine.ProtocolVLESSRealityXHTTP) ||
		!caps.SupportsProtocol(engine.ProtocolShadowTLSv3) ||
		!caps.SupportsProtocol(engine.ProtocolHysteria2) {
		t.Fatalf("missing canonical protocol in caps: %+v", caps.Protocols)
	}
}

func TestSingBoxComposeConfigAllProtocolsPassLibboxCheck(t *testing.T) {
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
					Reality: &engine.RealitySpec{PublicKey: realityPub, ShortID: "abcd"},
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
			name: "shadowtls-v3-trojan",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolShadowTLSv3, Server: "192.0.2.10", Port: 8443,
				ShadowTLS: &engine.ShadowTLSSpec{
					Version: 3, Password: "outer-password", ServerName: "www.microsoft.com",
					InnerProtocol: "trojan", InnerPassword: "inner-password",
				},
			},
		},
		{
			name: "shadowtls-v3-ss",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolShadowTLSv3, Server: "192.0.2.10", Port: 8443,
				ShadowTLS: &engine.ShadowTLSSpec{
					Version: 3, Password: "outer-password", ServerName: "www.microsoft.com",
					InnerProtocol: "shadowsocks", InnerPassword: "inner-password", InnerMethod: "aes-256-gcm",
				},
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
			name: "vless-ws",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolVLESS, Server: "nl.example.com", Port: 443,
				VLESS:     &engine.VLESSSpec{UUID: uuid, PacketEncoding: "xudp"},
				TLS:       &engine.TLSSpec{Enabled: true, ServerName: "nl.example.com", Fingerprint: "firefox", ALPN: []string{"http/1.1"}},
				Transport: &engine.TransportSpec{Type: engine.TransportWS, Path: "/ws", Host: "cdn.example.com", EarlyData: 2048},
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
			name: "anytls",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolAnyTLS, Server: "ch.example.com", Port: 443,
				AnyTLS: &engine.AnyTLSSpec{Password: "any-password"},
				TLS:    &engine.TLSSpec{Enabled: true, ServerName: "ch.example.com", Fingerprint: "safari"},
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
			// Verify sing-box itself validates the composed config!
			if err := libbox.CheckConfig(cfgStr); err != nil {
				if !(tc.name == "wireguard" && strings.Contains(err.Error(), "with_wireguard")) {
					t.Fatalf("libbox.CheckConfig(%s) failed: %v\nconfig=%s", tc.name, err, cfgStr)
				}
			}
			// Enforce zero localhost listeners, FakeIP present, no plain 1.1.1.1:53, RU direct preset.
			var doc struct {
				Inbounds     []map[string]any `json:"inbounds"`
				Experimental any              `json:"experimental"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Inbounds) != 1 || doc.Inbounds[0]["type"] != "tun" {
				t.Fatalf("%s: expected strictly 1 tun inbound, got %+v", tc.name, doc.Inbounds)
			}
			if doc.Experimental != nil {
				t.Fatalf("%s: unexpected experimental section", tc.name)
			}
			if !strings.Contains(cfgStr, engine.DefaultFakeIPv4Range) {
				t.Fatalf("%s: missing FakeIP range", tc.name)
			}
			if !strings.Contains(cfgStr, `"type":"local"`) {
				t.Fatalf("%s: missing local bootstrap DNS", tc.name)
			}
			if strings.Contains(cfgStr, `"type":"udp"`) && strings.Contains(cfgStr, `"1.1.1.1"`) {
				t.Fatalf("%s: forbidden plain udp 1.1.1.1 DNS found", tc.name)
			}
			if !strings.Contains(cfgStr, `"gosuslugi.ru"`) {
				t.Fatalf("%s: missing embedded RU direct preset", tc.name)
			}
		})
	}
}

func TestSingBoxLifecycleAndDialErrors(t *testing.T) {
	eng := New()
	if err := eng.Stop(); err != nil {
		t.Fatalf("idempotent Stop failed: %v", err)
	}
	stats := eng.Stats()
	if stats.EngineName != "singbox" || stats.UplinkBps != 0 || stats.DownlinkBps != 0 || !stats.ConnectedSince.IsZero() {
		t.Fatalf("unexpected idle stats: %+v", stats)
	}
	err := eng.Start(context.Background(), engine.TunDevice{FD: -1}, baseNeutralCfg(engine.OutboundSpec{
		Tag: "proxy", Protocol: engine.ProtocolShadowsocks, Server: "192.0.2.20", Port: 8388,
		Shadowsocks: &engine.ShadowsocksSpec{Method: "aes-256-gcm", Password: "p"},
	}), nil)
	if !errors.Is(err, engine.ErrInvalidTunDevice) {
		t.Fatalf("expected ErrInvalidTunDevice for FD=-1, got %v", err)
	}

	// Cancelled DialOutbound should fail cleanly without leaking sockets.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = eng.DialOutbound(ctx, engine.OutboundSpec{
		Tag: "proxy", Protocol: engine.ProtocolShadowsocks, Server: "192.0.2.20", Port: 8388,
		Shadowsocks: &engine.ShadowsocksSpec{Method: "aes-256-gcm", Password: "p"},
	}, "192.0.2.1:443", nil)
	if err == nil {
		t.Fatal("expected cancelled DialOutbound to fail")
	}
}

func TestSingBoxShadowTLSSS2022MultiplexAndFingerprint(t *testing.T) {
	eng := New()
	ipsk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 16))
	upsk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 16))
	spec := engine.OutboundSpec{
		Tag: "proxy", Protocol: engine.ProtocolShadowTLSv3, Server: "203.0.113.55", Port: 443,
		ShadowTLS: &engine.ShadowTLSSpec{
			Version: 3, Password: "outer-password", ServerName: "www.bing.com",
			InnerProtocol: "shadowsocks",
			InnerMethod:   "2022-blake3-aes-128-gcm",
			InnerPassword: ipsk + ":" + upsk,
		},
	}
	raw, err := eng.ComposeConfig(baseNeutralCfg(spec))
	if err != nil {
		t.Fatalf("ComposeConfig failed: %v", err)
	}
	if err := libbox.CheckConfig(string(raw)); err != nil {
		t.Fatalf("libbox.CheckConfig rejected ShadowTLS+SS2022+h2mux: %v", err)
	}
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var foundSS, foundST bool
	for _, ob := range doc.Outbounds {
		switch ob["type"] {
		case "shadowsocks":
			foundSS = true
			mux, _ := ob["multiplex"].(map[string]any)
			if mux == nil || mux["enabled"] != true || mux["protocol"] != "h2mux" || mux["max_connections"] != float64(1) {
				t.Fatalf("expected h2mux multiplex on inner shadowsocks, got %+v", mux)
			}
		case "shadowtls":
			foundST = true
			tlsObj, _ := ob["tls"].(map[string]any)
			utlsObj, _ := tlsObj["utls"].(map[string]any)
			if utlsObj == nil || utlsObj["enabled"] != true || utlsObj["fingerprint"] != "firefox" {
				t.Fatalf("expected default firefox uTLS fingerprint on shadowtls, got %+v", utlsObj)
			}
		}
	}
	if !foundSS || !foundST {
		t.Fatalf("expected both shadowsocks and shadowtls outbounds, got ss=%v st=%v", foundSS, foundST)
	}

	// Custom TLS fingerprint override
	spec.TLS = &engine.TLSSpec{Enabled: true, Fingerprint: "safari"}
	rawCustom, err := eng.ComposeConfig(baseNeutralCfg(spec))
	if err != nil {
		t.Fatalf("ComposeConfig custom fp failed: %v", err)
	}
	if !strings.Contains(string(rawCustom), `"fingerprint":"safari"`) {
		t.Fatalf("expected custom safari fingerprint, got %s", string(rawCustom))
	}
}

func TestSingBoxComposeConfigOptInLanProxyPassesLibboxCheck(t *testing.T) {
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
	if err := libbox.CheckConfig(string(raw)); err != nil {
		t.Fatalf("libbox.CheckConfig rejected LAN proxy config: %v\nconfig=%s", err, string(raw))
	}
	var doc struct {
		Inbounds []map[string]any `json:"inbounds"`
		Route    struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Inbounds) != 2 || doc.Inbounds[0]["type"] != "tun" || doc.Inbounds[1]["type"] != "mixed" {
		t.Fatalf("expected tun + mixed inbounds, got %+v", doc.Inbounds)
	}
	if doc.Route.Rules[0]["type"] != "logical" || doc.Route.Rules[0]["action"] != "reject" {
		t.Fatalf("expected logical RFC1918 ACL rule first, got %+v", doc.Route.Rules[0])
	}

	// Invalid port must fail validation.
	cfg.LanProxy.Port = 80
	if _, err := eng.ComposeConfig(cfg); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for privileged LAN proxy port, got %v", err)
	}
}
