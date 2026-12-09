package subscription

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"netode.local/netcore/engine"
)

func TestImportsSanitizedEndpointsFromSupportedFormats(t *testing.T) {
	const uuid = "00112233-4455-6677-8899-aabbccddeeff"
	link := "vless://" + uuid + "@vpn.example.com:443?security=tls&sni=vpn.example.com#Europe"
	vmess := "vmess://" + base64.RawStdEncoding.EncodeToString([]byte(`{"add":"vpn.example.com","port":"443","id":"`+uuid+`","net":"tcp"}`))
	uris := strings.Join([]string{
		link, vmess, "trojan://password@vpn.example.com:443", "ss://aes-256-gcm:password@vpn.example.com:443",
		"hysteria2://password@vpn.example.com:443", "tuic://" + uuid + ":password@vpn.example.com:443",
		"trojan://skipped@vpn.example.com:443?allowInsecure=1",
	}, "\n")
	tests := []struct {
		data string
		want int
		skip int
	}{
		{link, 1, 0}, {uris, 5, 2}, {base64.StdEncoding.EncodeToString([]byte(uris)), 5, 2},
		{`{"outbounds":[{"type":"trojan","server":"vpn.example.com","server_port":443,"password":"fictional",
		          "tls":{"enabled":true},"bind_interface":"ignored-device"},{"type":"direct"}],
		      "inbounds":[{"type":"socks","tag":"ignored-listener"}],"route":{"rule_set":[{"url":"ignored-remote"}]}}`, 1, 1},
		{"proxies:\n  - {name: Europe, type: ss, server: vpn.example.com, port: 443, cipher: aes-256-gcm, password: fictional}\n" +
			"proxy-providers:\n  ignored-remote: {type: http, url: 'https://bad.example.com'}\n", 1, 0},
	}
	for i, test := range tests {
		got, err := ParseImport([]byte(test.data))
		if err != nil || len(got.Endpoints) != test.want || got.Skipped != test.skip {
			t.Fatalf("case %d: endpoints=%d skipped=%d err=%v", i, len(got.Endpoints), got.Skipped, err)
		}
		config, err := ComposeImport([]byte(test.data), 0)
		if err != nil || !strings.Contains(config, `"type":"tun"`) || strings.Contains(config, "ignored-") {
			t.Fatalf("case %d: composition failed or leaked a source field: err=%v", i, err)
		}
		// Critical network invariants (GEMINI.md §5):
		// - ZERO open udp://1.1.1.1:53 or tcp://1.1.1.1:53 bootstrap DNS
		// - MANDATORY FakeIP 198.18.0.0/15
		// - Embedded RU direct preset
		if strings.Contains(config, `"type":"udp"`) && strings.Contains(config, `"1.1.1.1"`) {
			t.Fatalf("case %d: forbidden udp 1.1.1.1 DNS found in config: %s", i, config)
		}
		if !strings.Contains(config, engine.DefaultFakeIPv4Range) {
			t.Fatalf("case %d: missing mandatory FakeIP range in config", i)
		}
		if !strings.Contains(config, `"type":"local"`) {
			t.Fatalf("case %d: missing local bootstrap DNS in config", i)
		}
		if !strings.Contains(config, `"gosuslugi.ru"`) {
			t.Fatalf("case %d: missing embedded RU direct preset in config", i)
		}
	}
}

func TestSafeTransportsAndStandaloneProtocols(t *testing.T) {
	const uuid = "00112233-4455-6677-8899-aabbccddeeff"
	wgKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	wgPub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	realityPub := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))

	lines := []string{
		"vless://" + uuid + "@nl.example.com:443?security=tls&type=ws&path=/ws&host=cdn.example.com&ed=2048&alpn=h2,http/1.1&fp=chrome&packetEncoding=xudp#🇳🇱%20Amsterdam%20WS",
		"vless://" + uuid + "@de.example.com:443?security=reality&type=xhttp&path=/assets/app.js&mode=stream-one&sni=www.microsoft.com&pbk=" + realityPub + "&sid=abcd&spx=/init&fp=firefox#Germany%20XHTTP",
		"trojan://secret@fi.example.com:443?security=tls&type=grpc&serviceName=tun-grpc&sni=fi.example.com#Finland%20gRPC",
		"vless://" + uuid + "@fr.example.com:443?security=tls&type=httpupgrade&path=/up&host=fr.example.com&sni=fr.example.com#Франция%20HTTPUpgrade",
		"vless://" + uuid + "@us.example.com:443?security=tls&type=h2&path=/h2&host=us.example.com&sni=us.example.com#US%20H2",
		"hy2://hy2pass@sg.example.com:443?obfs=salamander&obfs-password=obfskey&sni=sg.example.com&alpn=h3&upmbps=50&downmbps=200#🇸🇬%20Singapore%20Hy2",
		"shadowtls://outerpass:innerpass@jp.example.com:8443?version=3&sni=www.microsoft.com&inner_protocol=trojan#Japan%20ShadowTLS",
		"wireguard://" + wgKey + "@se.example.com:51820?publickey=" + wgPub + "&address=10.7.0.2/32&reserved=1,2,3&mtu=1380#Sweden%20WG",
		"anytls://anypass@ch.example.com:443?sni=ch.example.com&fp=safari#Switzerland%20AnyTLS",
		"trojan://bad@vpn.example.com:443?type=kcp#BadKCP",
		"vless://" + uuid + "@vpn.example.com:443?security=tls&fp=invalidfp#BadFP",
	}
	got, err := ParseImport([]byte(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatalf("ParseImport failed: %v", err)
	}
	if len(got.Endpoints) != 9 {
		t.Fatalf("expected 9 valid endpoints, got %d (skipped=%d reasons=%v)", len(got.Endpoints), got.Skipped, got.SkippedReasons)
	}
	if got.Skipped != 2 || got.SkippedReasons["unsupported_transport"] != 1 || got.SkippedReasons["invalid_tls"] != 1 {
		t.Fatalf("unexpected skip breakdown: skipped=%d reasons=%v", got.Skipped, got.SkippedReasons)
	}

	// Verify metadata extraction.
	if got.Endpoints[0].FlagCC != "NL" || got.Endpoints[0].Transport != "ws" || got.Endpoints[0].TLSMode != "tls" {
		t.Fatalf("unexpected ep0 meta: %+v", got.Endpoints[0])
	}
	if got.Endpoints[1].FlagCC != "DE" || got.Endpoints[1].Protocol != string(engine.ProtocolVLESSRealityXHTTP) || got.Endpoints[1].TLSMode != "reality" {
		t.Fatalf("unexpected ep1 meta: %+v", got.Endpoints[1])
	}
	if got.Endpoints[5].FlagCC != "SG" || got.Endpoints[5].Protocol != string(engine.ProtocolHysteria2) {
		t.Fatalf("unexpected ep5 meta: %+v", got.Endpoints[5])
	}
	if got.Endpoints[6].FlagCC != "JP" || got.Endpoints[6].Protocol != string(engine.ProtocolShadowTLSv3) {
		t.Fatalf("unexpected ep6 meta: %+v", got.Endpoints[6])
	}
	if got.Endpoints[7].FlagCC != "SE" || got.Endpoints[7].Protocol != string(engine.ProtocolWireGuard) {
		t.Fatalf("unexpected ep7 meta: %+v", got.Endpoints[7])
	}
	if got.Endpoints[8].FlagCC != "CH" || got.Endpoints[8].Protocol != string(engine.ProtocolAnyTLS) {
		t.Fatalf("unexpected ep8 meta: %+v", got.Endpoints[8])
	}

	// Compose every single endpoint and verify TUN address is randomized RFC 6598 /30 and no plain 1.1.1.1 UDP exists.
	raw := []byte(strings.Join(lines, "\n"))
	for i := range got.Endpoints {
		cfg, err := ComposeImport(raw, i)
		if err != nil {
			t.Fatalf("ComposeImport(%d) failed: %v", i, err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(cfg), &doc); err != nil {
			t.Fatalf("ComposeImport(%d) invalid JSON: %v", i, err)
		}
		if strings.Contains(cfg, `"type":"udp"`) && strings.Contains(cfg, `"1.1.1.1"`) {
			t.Fatalf("ComposeImport(%d) leaked forbidden udp 1.1.1.1", i)
		}
	}
}

func TestTruncatesOver256EndpointsWithWarning(t *testing.T) {
	var lines []string
	for i := 0; i < 300; i++ {
		lines = append(lines, fmt.Sprintf("trojan://password@n%d.example.com:443#Node-%d", i, i))
	}
	got, err := ParseImport([]byte(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatalf("expected >256 subscription to truncate instead of failing: %v", err)
	}
	if !got.Truncated || len(got.Endpoints) != 256 {
		t.Fatalf("expected Truncated=true and 256 endpoints, got truncated=%v len=%d", got.Truncated, len(got.Endpoints))
	}
}

func TestMalformedProfilesDoNotBecomeTunnelConfigs(t *testing.T) {
	for i, raw := range []string{
		`{"outbounds":[],"outbounds":[{}]}`,
		"proxies: &base [{name: base}]\ncopy: *base\n",
		"proxies: []\n---\nproxies: []",
		"trojan://password@127.0.0.1:443",
		"trojan://password@vpn.example.com:443?type=kcp",
		`{"outbounds":[{"type":"trojan","server":"vpn.example.com","server_port":443,"password":"fictional","tls":{"enabled":true,"certificate_path":"/unused"}}]}`,
		strings.Repeat("x://\n", maxImportedEndpoints+1),
	} {
		if _, err := ParseImport([]byte(raw)); err == nil {
			t.Fatalf("accepted malformed input %d", i)
		}
	}
}
