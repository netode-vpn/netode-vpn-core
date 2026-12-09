//go:build engine_singbox || engine_xray

package engine_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"netode.local/netcore/common/routing"
	"netode.local/netcore/engine"
)

func conformanceFixtures() []struct {
	name          string
	spec          engine.OutboundSpec
	shadowTLSOnly bool
} {
	const uuid = "00112233-4455-6677-8899-aabbccddeeff"
	realityPub := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	wgPriv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	wgPub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))

	return []struct {
		name          string
		spec          engine.OutboundSpec
		shadowTLSOnly bool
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
			name:          "shadowtls-v3",
			shadowTLSOnly: true,
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolShadowTLSv3, Server: "192.0.2.10", Port: 8443,
				ShadowTLS: &engine.ShadowTLSSpec{
					Version: 3, Password: "outer", ServerName: "www.microsoft.com",
					InnerProtocol: "trojan", InnerPassword: "inner",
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
			name: "shadowsocks",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolShadowsocks, Server: "192.0.2.20", Port: 8388,
				Shadowsocks: &engine.ShadowsocksSpec{Method: "aes-256-gcm", Password: "ss-password"},
			},
		},
		{
			name: "vmess-ws",
			spec: engine.OutboundSpec{
				Tag: "proxy", Protocol: engine.ProtocolVMess, Server: "fr.example.com", Port: 443,
				VMess:     &engine.VMessSpec{UUID: uuid, Security: "auto"},
				TLS:       &engine.TLSSpec{Enabled: true, ServerName: "fr.example.com"},
				Transport: &engine.TransportSpec{Type: engine.TransportWS, Path: "/ws", Host: "fr.example.com"},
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
}

// TestEngineConformanceSanitizerInvariants runs against every engine compiled into the
// active build tag set (singbox and/or xray) and enforces identical security invariants.
func TestEngineConformanceSanitizerInvariants(t *testing.T) {
	registered := engine.Registered()
	if len(registered) == 0 {
		t.Skip("no concrete engine registered in this test binary")
	}

	for _, engName := range registered {
		if engName != "singbox" && engName != "xray" {
			continue
		}
		eng, err := engine.ByName(engName)
		if err != nil {
			t.Fatalf("ByName(%s): %v", engName, err)
		}
		caps := eng.Caps()

		for _, tc := range conformanceFixtures() {
			t.Run(engName+"/"+tc.name, func(t *testing.T) {
				cfg := engine.NeutralConfig{
					ProfileKind: "account",
					ProfileID:   "conformance",
					Outbound:    tc.spec,
					DNS:         routing.DefaultNeutralDNS(),
					Routing:     routing.DefaultRussianDirectRouting(),
					MTU:         1400,
					TunAddress:  "100.75.2.1/30",
				}
				raw, err := eng.ComposeConfig(cfg)
				if tc.shadowTLSOnly && !caps.SupportsShadowTLS {
					if !errors.Is(err, engine.ErrUnsupportedProtocol) {
						t.Fatalf("expected ErrUnsupportedProtocol for shadowtls on %s, got %v", engName, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("ComposeConfig failed: %v", err)
				}
				cfgStr := string(raw)

				// 1. Valid JSON.
				var doc map[string]any
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("invalid JSON: %v", err)
				}
				// 2. Mandatory FakeIP 198.18.0.0/15.
				if !strings.Contains(cfgStr, engine.DefaultFakeIPv4Range) {
					t.Fatal("missing mandatory FakeIP 198.18.0.0/15")
				}
				// 3. ZERO plain 1.1.1.1:53 direct DNS.
				if (strings.Contains(cfgStr, `"type":"udp"`) || strings.Contains(cfgStr, `"type":"tcp"`)) && strings.Contains(cfgStr, `"1.1.1.1"`) {
					t.Fatal("forbidden plain udp/tcp 1.1.1.1 DNS found")
				}
				if strings.Contains(cfgStr, `"1.1.1.1:53"`) || strings.Contains(cfgStr, `"udp://1.1.1.1"`) {
					t.Fatal("forbidden 1.1.1.1:53 DNS found")
				}
				// 4. ZERO localhost listeners / remote APIs.
				for _, bad := range []string{`"type":"socks"`, `"type":"mixed"`, `"protocol":"socks"`, `"protocol":"http"`, `"clash_api"`, `"v2ray_api"`, `"HandlerService"`, `"StatsService"`} {
					if strings.Contains(cfgStr, bad) {
						t.Fatalf("forbidden listener/API token %s found", bad)
					}
				}
				if _, hasAPI := doc["api"]; hasAPI {
					t.Fatal("api section present")
				}
				if _, hasRev := doc["reverse"]; hasRev {
					t.Fatal("reverse section present")
				}
				// 5. RU direct preset present.
				if !strings.Contains(cfgStr, "gosuslugi.ru") {
					t.Fatal("missing embedded RU direct preset")
				}
				// 6. IPv6 reject present.
				if engName == "singbox" && !strings.Contains(cfgStr, `"ip_version":6`) {
					t.Fatal("singbox missing IPv6 reject")
				}
				if engName == "xray" && !strings.Contains(cfgStr, `"::/0"`) {
					t.Fatal("xray missing IPv6 reject")
				}
			})
		}
	}
}
