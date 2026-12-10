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
