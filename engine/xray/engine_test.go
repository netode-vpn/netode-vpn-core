//go:build engine_xray

package xray

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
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
