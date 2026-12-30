package routing

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTunnelDNSInStrictMode(t *testing.T) {
	const base = `{"route":{"rules":[{"ip_version":6,"action":"reject"},{"ip_cidr":["198.18.0.0/15"],"action":"reject"}],"final":"proxy","auto_detect_interface":true},"outbounds":[{"tag":"proxy"}]}`
	config, err := ApplyTunnelDNS(base, []DestinationRule{{Domain, "example.net", Direct}}, true, CloudPreset{})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"action":"hijack-dns","port":[53]`, `"port":[853]`, `"final":"netode-dns-vpn"`,
		`"detour":"proxy"`, `"server_name":"cloudflare-dns.com"`, `"ip_version":6`, `"198.18.0.0/15"`, fakeResolver, `"cache_file"`} {
		if !strings.Contains(config, field) {
			t.Fatalf("missing protected DNS configuration %s", field)
		}
	}
	for _, field := range []string{directOutbound, "example.net"} {
		if strings.Contains(config, field) {
			t.Fatalf("strict DNS unexpectedly enabled %s", field)
		}
	}
}

func TestTunnelLANKeepsProtectionAndExplicitVPNRules(t *testing.T) {
	const base = `{"route":{"rules":[{"ip_version":6,"action":"reject"},{"ip_cidr":["198.18.0.0/15"],"action":"reject"}],"final":"proxy","auto_detect_interface":true},"outbounds":[{"tag":"proxy"}]}`
	rules := []DestinationRule{{IP, "192.168.1.50", VPN}}
	lan := []string{"192.168.1.0/24"}
	got, err := ApplyTunnelNetwork(base, rules, false, CloudPreset{}, lan)
	if err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, guard := range []string{`"ip_version":6`, `"action":"hijack-dns","port":[53]`, `"192.168.1.50/32"`,
		`"ip_cidr":["192.168.1.0/24"],"network":["tcp","udp"],"outbound":"local-network","udp_connect":true`} {
		index := strings.Index(got, guard)
		if index <= last {
			t.Fatalf("missing or misplaced routing rule %s: %s", guard, got)
		}
		last = index
	}
	strict, err := ApplyTunnelNetwork(base, rules, true, CloudPreset{}, lan)
	if err != nil || strings.Contains(strict, "local-network") {
		t.Fatalf("strict mode installed LAN bypass: %s, %v", strict, err)
	}
	for _, invalid := range []string{"0.0.0.0/0", "172.0.0.0/8", "169.254.0.0/16", "192.168.1.1/24", "fd00::/64"} {
		if _, err := ApplyTunnelNetwork(base, nil, false, CloudPreset{}, []string{invalid}); err != ErrTunnelRouting {
			t.Errorf("accepted non-LAN prefix %s: %v", invalid, err)
		}
	}
}

func TestApplyIPRulesKeepsDefaultsAndProtectsExistingRules(t *testing.T) {
	const base = `{"route":{"rules":[{"ip_version":6,"action":"reject"}],"final":"proxy","auto_detect_interface":true},"outbounds":[{"type":"vless","tag":"proxy"}],"dns":{"final":"existing"},"inbounds":[]}`
	rules := []DestinationRule{
		{IP, "192.0.2.3/24", Direct},
		{IP, "192.0.2.4", VPN},
		{IP, "2001:db8::/48", VPN},
	}
	for _, input := range [][]DestinationRule{rules, rules[1:]} {
		got, err := ApplyDestinationRules(base, input, len(input) == len(rules))
		if err != nil || got != base {
			t.Fatalf("strict or no active IPv4 direct rules changed the base: %s, %v", got, err)
		}
	}
	got, err := ApplyDestinationRules(base, rules, false)
	if err != nil {
		t.Fatal(err)
	}
	var output struct {
		Route struct {
			Final string            `json:"final"`
			Rules []json.RawMessage `json:"rules"`
		} `json:"route"`
		Outbounds []json.RawMessage `json:"outbounds"`
		DNS       json.RawMessage   `json:"dns"`
	}
	if err = json.Unmarshal([]byte(got), &output); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`{"ip_version":6,"action":"reject"}`,
		`{"action":"route","outbound":"proxy","port":[53,853]}`,
		`{"action":"route","ip_cidr":["198.18.0.0/15"],"outbound":"proxy"}`,
		`{"action":"route","ip_cidr":["192.0.2.4/32"],"outbound":"proxy"}`,
		`{"action":"route","ip_cidr":["192.0.2.0/24"],"outbound":"local-ip-direct"}`,
	}
	if output.Route.Final != "proxy" || string(output.DNS) != `{"final":"existing"}` ||
		len(output.Outbounds) != 2 || len(output.Route.Rules) != len(want) {
		t.Fatalf("unexpected configuration: %s", got)
	}
	for i, rule := range output.Route.Rules {
		if string(rule) != want[i] {
			t.Errorf("rule %d: got %s, want %s", i, rule, want[i])
		}
	}
	if _, err := ApplyDestinationRules(`{"route":{"final":"direct"}}`, rules, false); err == nil {
		t.Fatal("unexpected base routed direct traffic")
	}
}

func TestApplyIPv6RulesRequireKnownTunnelRejectPolicy(t *testing.T) {
	const missingGuard = `{"outbounds":[{"tag":"proxy"}],"route":{"rules":[],"final":"proxy","auto_detect_interface":true},"inbounds":[{"type":"tun","address":["100.96.0.1/30"]}]}`
	const missingTun = `{"outbounds":[{"tag":"proxy"}],"route":{"rules":[{"ip_version":6,"action":"reject"}],"final":"proxy","auto_detect_interface":true},"inbounds":[]}`
	for _, config := range []string{missingGuard, missingTun} {
		rules := []DestinationRule{{IP, "2001:db8::/32", Direct}}
		if _, err := ApplyDestinationRules(config, rules, false); err != ErrTunnelRouting {
			t.Errorf("unexpected result for an unrecognized tunnel: %v", err)
		}
	}
}

func TestTunnelLanProxyAddsMixedInboundAndACLOnlyWhenEnabled(t *testing.T) {
	const base = `{"inbounds":[{"type":"tun","tag":"tun-in","address":["100.96.0.1/30"]}],"route":{"rules":[{"ip_version":6,"action":"reject"},{"ip_cidr":["198.18.0.0/15"],"action":"reject"}],"final":"proxy","auto_detect_interface":true},"outbounds":[{"tag":"proxy"}]}`

	// Disabled (default): zero mixed inbound and zero ACL rules.
	disabled, err := ApplyTunnelNetworkWithLanProxy(base, nil, false, CloudPreset{}, nil, LanProxyOptions{Enabled: false, Port: 10808})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(disabled, `"type":"mixed"`) || strings.Contains(disabled, lanProxyInboundTag) {
		t.Fatalf("disabled lan proxy leaked mixed inbound: %s", disabled)
	}

	// Enabled on valid port: adds mixed inbound at index 1 + RFC1918 source ACL + anti-SSRF reject before existing rules.
	enabled, err := ApplyTunnelNetworkWithLanProxy(base, nil, false, CloudPreset{}, nil, LanProxyOptions{Enabled: true, Port: 10808})
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Inbounds []map[string]any `json:"inbounds"`
		Route    struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(enabled), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Inbounds) != 2 || parsed.Inbounds[0]["type"] != "tun" || parsed.Inbounds[1]["type"] != "mixed" {
		t.Fatalf("unexpected inbounds: %+v", parsed.Inbounds)
	}
	if parsed.Inbounds[1]["tag"] != lanProxyInboundTag || parsed.Inbounds[1]["listen"] != "0.0.0.0" || parsed.Inbounds[1]["listen_port"] != float64(10808) {
		t.Fatalf("unexpected mixed inbound fields: %+v", parsed.Inbounds[1])
	}
	if len(parsed.Route.Rules) < 3 || parsed.Route.Rules[0]["type"] != "logical" || parsed.Route.Rules[0]["mode"] != "and" || parsed.Route.Rules[0]["action"] != "reject" {
		t.Fatalf("expected leading logical RFC1918 ACL rule, got: %+v", parsed.Route.Rules)
	}
	if !strings.Contains(enabled, `"100.64.0.0/10"`) || !strings.Contains(enabled, `"127.0.0.0/8"`) {
		t.Fatalf("missing anti-SSRF block in enabled lan proxy config: %s", enabled)
	}

	// Strict mode still allows opt-in LAN proxy inbound, but keeps zero direct outbound.
	strictCfg, err := ApplyTunnelNetworkWithLanProxy(base, []DestinationRule{{Domain, "example.ru", Direct}}, true, CloudPreset{}, []string{"192.168.1.0/24"}, LanProxyOptions{Enabled: true, Port: 10808})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strictCfg, lanProxyInboundTag) || strings.Contains(strictCfg, "local-network") || strings.Contains(strictCfg, directOutbound) {
		t.Fatalf("unexpected strict mode lan proxy config: %s", strictCfg)
	}

	// Invalid ports are rejected.
	for _, badPort := range []int{0, 80, 1023, 65536} {
		if _, err := ApplyTunnelNetworkWithLanProxy(base, nil, false, CloudPreset{}, nil, LanProxyOptions{Enabled: true, Port: badPort}); err != ErrTunnelRouting {
			t.Errorf("accepted invalid lan proxy port %d: %v", badPort, err)
		}
	}

	// Base config with pre-injected extra inbound is rejected.
	const tainted = `{"inbounds":[{"type":"tun","address":["100.96.0.1/30"]},{"type":"socks","listen_port":1080}],"route":{"rules":[],"final":"proxy","auto_detect_interface":true},"outbounds":[{"tag":"proxy"}]}`
	if _, err := ApplyTunnelNetworkWithLanProxy(tainted, nil, false, CloudPreset{}, nil, LanProxyOptions{Enabled: true, Port: 10808}); err != ErrTunnelRouting {
		t.Fatalf("accepted tainted base config with extra inbound: %v", err)
	}
}
