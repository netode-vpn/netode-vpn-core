//go:build engine_singbox && with_gvisor

package netapi

import (
	"context"
	"net/netip"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func TestIPDestinationRulesSingBox(t *testing.T) {
	base, err := ComposeClassicSubscription([]byte("vless://00112233-4455-6677-8899-aabbccddeeff@node.example.org:443?security=tls"), 0)
	if err != nil {
		t.Fatal(err)
	}
	local := []byte(`[{"kind":"ip","value":"192.0.2.0/24","action":"direct"},{"kind":"ip","value":"198.18.0.0/15","action":"direct"},{"kind":"ip","value":"2001:db8::/32","action":"direct"},{"kind":"ip","value":"2001:db8::2","action":"vpn"},{"kind":"ip","value":"fc00::/18","action":"direct"},{"kind":"ip","value":"fe80::/10","action":"direct"}]`)
	ctx := box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(),
		include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry())
	choose := func(strict bool, check func(instance *box.Box)) {
		t.Helper()
		config, err := ApplyDestinationRules(base, local, strict)
		if err != nil {
			t.Fatal(err)
		}
		if err := libbox.CheckConfig(config); err != nil {
			t.Fatal(err)
		}
		options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
		if err != nil {
			t.Fatal(err)
		}
		tun := options.Inbounds[0].Options.(*option.TunInboundOptions)
		wantAddresses := 2
		if strict {
			wantAddresses = 1
		}
		if len(tun.Address) != wantAddresses || (!strict && tun.Address[1].String() != "fd00:6e65:746f::1/126") {
			t.Fatalf("unexpected TUN addresses: %v", tun.Address)
		}
		instance, err := box.New(box.Options{Context: ctx, Options: options})
		if err != nil {
			t.Fatal(err)
		}
		defer instance.Close()
		check(instance)
	}
	selected := func(instance *box.Box, ip string, port uint16, network string) string {
		addr := netip.MustParseAddr(ip)
		metadata := adapter.InboundContext{IPVersion: 4, Network: network,
			Destination: M.Socksaddr{Addr: addr, Port: port}}
		if addr.Is6() {
			metadata.IPVersion = 6
		}
		for _, entry := range instance.Router().Rules() {
			metadata.ResetRuleCache()
			if entry.Match(&metadata) {
				if route, ok := entry.Action().(*rule.RuleActionRoute); ok {
					return route.Outbound
				}
				return entry.Action().Type()
			}
		}
		return instance.Outbound().Default().Tag()
	}
	choose(false, func(instance *box.Box) {
		for _, row := range []struct {
			address string
			port    uint16
			network string
			want    string
		}{
			{"192.0.2.31", 443, "tcp", "local-ip-direct"},
			{"192.0.2.31", 53, "udp", "hijack-dns"},
			{"192.0.2.31", 853, "tcp", "proxy"},
			{"192.0.2.31", 853, "udp", "proxy"},
			{"198.18.2.31", 443, "tcp", "reject"},
			{"192.0.3.31", 443, "tcp", "proxy"},
			{"2001:db8::1", 443, "tcp", "local-ip-direct"},
			{"2001:db8::1", 53, "udp", "reject"},
			{"2001:db8::1", 853, "tcp", "reject"},
			{"2001:db8::2", 443, "tcp", "reject"},
			{"2001:db9::1", 443, "tcp", "reject"},
			{"fc00::1", 443, "tcp", "reject"},
			{"fe80::1", 443, "tcp", "reject"},
		} {
			if got := selected(instance, row.address, row.port, row.network); got != row.want {
				t.Errorf("%s:%d/%s matched %s, want %s", row.address, row.port, row.network, got, row.want)
			}
		}
	})
	choose(true, func(instance *box.Box) {
		if got := selected(instance, "192.0.2.31", 443, "tcp"); got != "proxy" {
			t.Errorf("strict mode matched %s, want proxy", got)
		}
		if got := selected(instance, "2001:db8::1", 443, "tcp"); got != "reject" {
			t.Errorf("strict IPv6 matched %s, want reject", got)
		}
	})
}
