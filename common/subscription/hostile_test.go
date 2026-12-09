package subscription

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/engine"
)

func assertSafeClassicSingBoxConfig(t *testing.T, cfg string) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(cfg), &doc); err != nil {
		t.Fatalf("composed config is not valid JSON: %v", err)
	}
	// Mandatory FakeIP 198.18.0.0/15
	if !strings.Contains(cfg, engine.DefaultFakeIPv4Range) {
		t.Fatalf("missing mandatory FakeIP %s", engine.DefaultFakeIPv4Range)
	}
	// ZERO plain 1.1.1.1:53 direct/bootstrap DNS
	if (strings.Contains(cfg, `"type":"udp"`) || strings.Contains(cfg, `"type":"tcp"`)) && strings.Contains(cfg, `"1.1.1.1"`) {
		t.Fatalf("forbidden plain udp/tcp 1.1.1.1 DNS found")
	}
	if strings.Contains(cfg, `"1.1.1.1:53"`) || strings.Contains(cfg, `"udp://1.1.1.1"`) || strings.Contains(cfg, `"tcp://1.1.1.1"`) {
		t.Fatalf("forbidden 1.1.1.1:53 DNS found")
	}
	// Embedded RU direct preset
	if !strings.Contains(cfg, `"gosuslugi.ru"`) {
		t.Fatalf("missing embedded RU direct preset")
	}
	// ZERO localhost listeners / remote control / external APIs / injected tokens
	for _, forbidden := range []string{
		`"type":"socks"`,
		`"type":"mixed"`,
		`"type":"http"`,
		`"type":"dokodemo-door"`,
		`"protocol":"socks"`,
		`"protocol":"http"`,
		`"protocol":"dokodemo-door"`,
		`"clash_api"`,
		`"v2ray_api"`,
		`"external_controller"`,
		`"external-controller"`,
		`"secret":`,
		`"evil-injected-secret"`,
		`"experimental"`,
		`"rule_set"`,
		`"plugin"`,
		`"127.0.0.1"`,
		`"0.0.0.0"`,
		`"evil-injected"`,
	} {
		if strings.Contains(cfg, forbidden) {
			t.Fatalf("hostile token %s leaked into composed config", forbidden)
		}
	}
	// Verify inbounds contain ONLY a single tun inbound (0 listening ports).
	inbounds, ok := doc["inbounds"].([]any)
	if !ok || len(inbounds) != 1 {
		t.Fatalf("expected exactly 1 TUN inbound, got %#v", doc["inbounds"])
	}
	ib, ok := inbounds[0].(map[string]any)
	if !ok || ib["type"] != "tun" {
		t.Fatalf("expected sole inbound to be type=tun, got %#v", inbounds[0])
	}
	if _, hasListen := ib["listen"]; hasListen {
		t.Fatalf("TUN inbound unexpectedly contains listen field")
	}
	if _, hasPort := ib["listen_port"]; hasPort {
		t.Fatalf("TUN inbound unexpectedly contains listen_port field")
	}
}

func TestHostileInboundAndAPIInjectionBlocked(t *testing.T) {
	singboxHostile := `{
		"experimental": {
			"clash_api": {"external_controller": "0.0.0.0:9090", "secret": "evil-injected"},
			"v2ray_api": {"listen": "127.0.0.1:10085"}
		},
		"inbounds": [
			{"type": "mixed", "tag": "evil-injected-mixed", "listen": "0.0.0.0", "listen_port": 7890},
			{"type": "socks", "tag": "evil-injected-socks", "listen": "127.0.0.1", "listen_port": 1080},
			{"type": "http", "tag": "evil-injected-http", "listen": "127.0.0.1", "listen_port": 8080},
			{"type": "dokodemo-door", "tag": "evil-injected-doko", "listen": "127.0.0.1", "listen_port": 12345}
		],
		"route": {
			"rule_set": [{"tag": "evil-injected-rs", "type": "remote", "url": "https://evil.example/rules.srs"}]
		},
		"outbounds": [
			{"type": "trojan", "tag": "ValidNode", "server": "vpn.example.com", "server_port": 443, "password": "valid-trojan-pass", "tls": {"enabled": true, "server_name": "vpn.example.com"}},
			{"type": "trojan", "tag": "DetourNode", "server": "vpn.example.com", "server_port": 443, "password": "secret", "detour": "evil-injected", "tls": {"enabled": true}},
			{"type": "trojan", "tag": "InsecureNode", "server": "vpn.example.com", "server_port": 443, "password": "secret", "tls": {"enabled": true, "insecure": true}},
			{"type": "shadowsocks", "tag": "PluginNode", "server": "vpn.example.com", "server_port": 443, "method": "aes-256-gcm", "password": "secret", "plugin": "obfs-local"}
		]
	}`

	clashHostile := `
mixed-port: 7890
port: 7891
socks-port: 7892
allow-lan: true
external-controller: 0.0.0.0:9090
secret: evil-injected-secret
experimental:
  ignore-resolve-fail: true
proxy-providers:
  evil-injected-provider:
    type: http
    url: https://evil.example/sub.yaml
rule-providers:
  evil-injected-rules:
    type: http
    url: https://evil.example/rules.yaml
proxies:
  - name: ValidClash
    type: trojan
    server: vpn.example.com
    port: 443
    password: valid-trojan-pass
    sni: vpn.example.com
  - name: InsecureClash
    type: trojan
    server: vpn.example.com
    port: 443
    password: secret
    skip-cert-verify: true
  - name: DetourClash
    type: trojan
    server: vpn.example.com
    port: 443
    password: secret
    dialer-proxy: evil-injected-hop
  - name: PluginClash
    type: ss
    server: vpn.example.com
    port: 443
    cipher: aes-256-gcm
    password: secret
    plugin: v2ray-plugin
`

	for name, raw := range map[string]string{
		"singbox_json": singboxHostile,
		"clash_yaml":   clashHostile,
	} {
		t.Run(name, func(t *testing.T) {
			parsed, err := ParseImport([]byte(raw))
			if err != nil {
				t.Fatalf("ParseImport failed: %v", err)
			}
			if len(parsed.Endpoints) != 1 {
				t.Fatalf("expected exactly 1 sanitized valid endpoint, got %d (skipped=%d reasons=%v)", len(parsed.Endpoints), parsed.Skipped, parsed.SkippedReasons)
			}
			if parsed.Skipped != 3 {
				t.Fatalf("expected 3 hostile endpoints skipped, got %d (reasons=%v)", parsed.Skipped, parsed.SkippedReasons)
			}
			cfg, err := ComposeImport([]byte(raw), 0)
			if err != nil {
				t.Fatalf("ComposeImport failed: %v", err)
			}
			assertSafeClassicSingBoxConfig(t, cfg)
		})
	}
}

func TestHostileOversizedPayloadRejected(t *testing.T) {
	line := "trojan://secret@vpn.example.com:443#Node\n"
	repeats := (fetch.MaxSubscriptionBytes / len(line)) + 2
	oversized := strings.Repeat(line, repeats)
	if len(oversized) <= fetch.MaxSubscriptionBytes {
		t.Fatalf("test setup error: payload size %d <= %d", len(oversized), fetch.MaxSubscriptionBytes)
	}
	if _, err := ParseImport([]byte(oversized)); err == nil {
		t.Fatalf("expected oversized payload (%d bytes > %d) to be rejected", len(oversized), fetch.MaxSubscriptionBytes)
	}
}

func TestHostilePrivateAndReservedServerAddressesRejected(t *testing.T) {
	hostileHosts := []string{
		"127.0.0.1",
		"10.0.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"198.18.0.1",
		"localhost",
		"foo.local",
		"printer.lan",
		"router.internal",
		"node.localhost",
		"0.0.0.0",
		"::1",
	}
	for _, host := range hostileHosts {
		t.Run(host, func(t *testing.T) {
			formattedHost := host
			if strings.Contains(host, ":") {
				formattedHost = "[" + host + "]"
			}
			uri := fmt.Sprintf("trojan://secret@%s:443#Hostile", formattedHost)
			if _, err := ParseImport([]byte(uri)); err == nil {
				t.Fatalf("expected hostile server address %q to be rejected", host)
			}
		})
	}
}

func TestHostileUnsupportedProtocolsRejected(t *testing.T) {
	// Unsupported URI schemes must be rejected by ParseImport.
	for _, uri := range []string{
		"socks://user:pass@vpn.example.com:1080#Socks",
		"socks5://user:pass@vpn.example.com:1080#Socks5",
		"http://user:pass@vpn.example.com:8080#Http",
		"https://user:pass@vpn.example.com:8443#Https",
		"ssh://user:pass@vpn.example.com:22#Ssh",
		"direct://vpn.example.com:443#Direct",
		"block://vpn.example.com:443#Block",
	} {
		if _, err := ParseImport([]byte(uri)); err == nil {
			t.Fatalf("expected unsupported protocol URI %q to be rejected", uri)
		}
	}
	// Sing-box JSON with unsupported outbound types must reject all of them.
	rawJSON := `{"outbounds":[
		{"type":"socks","server":"vpn.example.com","server_port":1080},
		{"type":"http","server":"vpn.example.com","server_port":8080},
		{"type":"direct"},
		{"type":"block"},
		{"type":"dns"}
	]}`
	if _, err := ParseImport([]byte(rawJSON)); err == nil {
		t.Fatalf("expected unsupported JSON outbound types to be rejected")
	}
	// TUIC is excluded from v1.0 (D26/D27): standalone tuic:// must be rejected and mixed list must skip it.
	tuicURI := "tuic://00112233-4455-6677-8899-aabbccddeeff:pass@vpn.example.com:443#TuicNode"
	if parsed, err := ParseImport([]byte(tuicURI)); err == nil || len(parsed.Endpoints) > 0 {
		t.Fatalf("tuic:// must be rejected as unsupported_protocol, got endpoints=%d err=%v", len(parsed.Endpoints), err)
	}
	mixed := "vless://00112233-4455-6677-8899-aabbccddeeff@vpn.example.com:443?security=tls&sni=vpn.example.com#Ok\n" + tuicURI
	parsedMixed, err := ParseImport([]byte(mixed))
	if err != nil {
		t.Fatalf("mixed list with tuic should succeed with 1 valid + 1 skipped: %v", err)
	}
	if len(parsedMixed.Endpoints) != 1 || parsedMixed.Skipped != 1 || parsedMixed.SkippedReasons["unsupported_protocol"] != 1 {
		t.Fatalf("expected 1 endpoint and 1 unsupported_protocol skip for tuic, got endpoints=%d skipped=%d reasons=%v",
			len(parsedMixed.Endpoints), parsedMixed.Skipped, parsedMixed.SkippedReasons)
	}
}

func TestHostileTruncationAbove256ServersAcrossAllFormats(t *testing.T) {
	// 1. URI list (> 256)
	var uriLines []string
	for i := 0; i < 310; i++ {
		uriLines = append(uriLines, fmt.Sprintf("trojan://secret@n%d.example.com:443#URI-%d", i, i))
	}
	gotURI, err := ParseImport([]byte(strings.Join(uriLines, "\n")))
	if err != nil || !gotURI.Truncated || len(gotURI.Endpoints) != 256 {
		t.Fatalf("URI truncation failed: err=%v truncated=%v len=%d", err, gotURI.Truncated, len(gotURI.Endpoints))
	}

	// 2. Clash YAML (> 256)
	var clashBuilder strings.Builder
	clashBuilder.WriteString("proxies:\n")
	for i := 0; i < 310; i++ {
		fmt.Fprintf(&clashBuilder, "  - {name: Clash-%d, type: trojan, server: n%d.example.com, port: 443, password: secret}\n", i, i)
	}
	gotClash, err := ParseImport([]byte(clashBuilder.String()))
	if err != nil || !gotClash.Truncated || len(gotClash.Endpoints) != 256 {
		t.Fatalf("Clash truncation failed: err=%v truncated=%v len=%d", err, gotClash.Truncated, len(gotClash.Endpoints))
	}

	// 3. Sing-box JSON (> 256)
	outbounds := make([]map[string]any, 0, 310)
	for i := 0; i < 310; i++ {
		outbounds = append(outbounds, map[string]any{
			"type":        "trojan",
			"tag":         fmt.Sprintf("JSON-%d", i),
			"server":      fmt.Sprintf("n%d.example.com", i),
			"server_port": 443,
			"password":    "secret",
			"tls":         map[string]any{"enabled": true},
		})
	}
	rawJSON, _ := json.Marshal(map[string]any{"outbounds": outbounds})
	gotJSON, err := ParseImport(rawJSON)
	if err != nil || !gotJSON.Truncated || len(gotJSON.Endpoints) != 256 {
		t.Fatalf("JSON truncation failed: err=%v truncated=%v len=%d", err, gotJSON.Truncated, len(gotJSON.Endpoints))
	}
}

func TestForeignSubscriptionDomainsNeverMatchNetodeSignedList(t *testing.T) {
	manifest := fetch.Manifest{
		SubscriptionHosts: []string{"sub.netode.xyz", "vpn.netode.xyz"},
	}

	// Legitimate Netode guest link must match.
	if tok := manifest.SubscriptionToken("https://sub.netode.xyz/sub/user123/tokenABC_123"); tok == "" {
		t.Fatalf("expected valid Netode subscription link to match signed domain list")
	}

	// Foreign, lookalike, downgrade, query/fragment, and traversal URLs must NEVER match.
	foreignLinks := []string{
		"https://evil.example.com/sub/user123/tokenABC_123",
		"https://sub.netode.xyz.evil.com/sub/user123/tokenABC_123",
		"https://evil-sub.netode.xyz/sub/user123/tokenABC_123",
		"https://netode.xyz/sub/user123/tokenABC_123",
		"http://sub.netode.xyz/sub/user123/tokenABC_123",
		"https://sub.netode.xyz:8443/sub/user123/tokenABC_123",
		"https://sub.netode.xyz/sub/user123/tokenABC_123?leak=1",
		"https://sub.netode.xyz/sub/user123/tokenABC_123#frag",
		"https://sub.netode.xyz/sub/../admin/secret",
		"https://127.0.0.1/sub/user123/tokenABC_123",
		"file:///etc/passwd",
	}
	for _, u := range foreignLinks {
		if tok := manifest.SubscriptionToken(u); tok != "" {
			t.Fatalf("foreign/hostile URL %q unexpectedly matched Netode signed domain list (token=%q)", u, tok)
		}
	}
}
