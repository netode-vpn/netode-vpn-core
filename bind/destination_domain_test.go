//go:build engine_singbox && with_gvisor

package netapi

import (
	"context"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestDomainDestinationRulesDNSAndRouting(t *testing.T) {
	t.Run("local", func(t *testing.T) { checkDomainDestinationRules(t, false) })
	t.Run("cloud", func(t *testing.T) { checkDomainDestinationRules(t, true) })
}

func TestInterceptedDNSConfigWithoutDestinationRules(t *testing.T) {
	for _, makeConfig := range []func() (string, error){
		func() (string, error) {
			return ComposeLabProfile([]byte(`{"server":"127.0.0.1","port":1,"uuid":"00112233-4455-6677-8899-aabbccddeeff","server_name":"example.com","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":""}`))
		},
		func() (string, error) {
			return ComposeClassicSubscription([]byte("vless://00112233-4455-6677-8899-aabbccddeeff@node.example.org:443?security=tls"), 0)
		},
	} {
		base, err := makeConfig()
		if err != nil {
			t.Fatal(err)
		}
		config, err := ApplyTunnelDNS(base, []byte("[]"), true, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := libbox.CheckConfig(config); err != nil {
			t.Fatal(err)
		}
	}
}

func checkDomainDestinationRules(t *testing.T, cloud bool) {
	base, err := ComposeLabProfile([]byte(`{"server":"127.0.0.1","port":1,"uuid":"00112233-4455-6677-8899-aabbccddeeff","server_name":"example.com","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":""}`))
	if err != nil {
		t.Fatal(err)
	}
	rules := []byte(`[{"kind":"domain","value":"direct.example","action":"direct"},{"kind":"suffix","value":"vpn.example","action":"vpn"}]`)
	var preset []byte
	local := rules
	if cloud {
		local = []byte(`[{"kind":"suffix","value":"vpn.example","action":"vpn"}]`)
		preset = []byte(`{"v":1,"rules":[{"kind":"domain","value":"direct.example"},{"kind":"suffix","value":"vpn.example"}]}`)
	}
	config, err := ApplyDestinationRulesWithPreset(base, local, false, preset)
	if err != nil {
		t.Fatal(err)
	}
	if err = libbox.CheckConfig(config); err != nil {
		t.Fatal(err)
	}
	classic, err := ComposeClassicSubscription([]byte("vless://00112233-4455-6677-8899-aabbccddeeff@node.example.org:443?security=tls"), 0)
	if err != nil {
		t.Fatal(err)
	}
	classic, err = ApplyDestinationRules(classic, rules, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = libbox.CheckConfig(classic); err != nil {
		t.Fatal(err)
	}
	strict, err := ApplyDestinationRulesWithPreset(base, local, true, preset)
	if err != nil || strict != base {
		t.Fatalf("strict mode activated domain exceptions: %v", err)
	}

	ctx := service.ContextWithDefaultRegistry(context.Background())
	ctx = box.Context(ctx, include.InboundRegistry(), include.OutboundRegistry(), include.EndpointRegistry(),
		include.DNSTransportRegistry(), include.ServiceRegistry())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	for i, server := range options.DNS.Servers {
		if server.Tag == "netode-dns-vpn" {
			https, ok := server.Options.(*option.RemoteHTTPSDNSServerOptions)
			if !ok || https.Detour != "proxy" {
				t.Fatal("DNS resolver can leave the proxy")
			}
			// Keep resolution completely on-device in this test, including
			// the domain's real address lookup before the direct connection.
			local := []byte(`{"type":"hosts","tag":"netode-dns-vpn","predefined":{"direct.example":["127.0.0.1"],"child.vpn.example":["127.0.0.1"],"other.example":["127.0.0.1"]}}`)
			replacement, err := json.UnmarshalExtendedContext[option.DNSServerOptions](ctx, local)
			if err != nil {
				t.Fatal(err)
			}
			options.DNS.Servers[i] = replacement
		}
	}
	options.Experimental.CacheFile.Path = filepath.Join(t.TempDir(), "fakeip.db")
	options.Inbounds = nil
	options.Route.AutoDetectInterface = false
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	resolver := service.FromContext[adapter.DNSRouter](ctx)
	query := func(name string, kind uint16) *dns.Msg {
		t.Helper()
		request := new(dns.Msg)
		request.SetQuestion(name, kind)
		reply, err := resolver.Exchange(ctx, request, adapter.DNSQueryOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	fakeAddress := func(name string) netip.Addr {
		t.Helper()
		reply := query(name, dns.TypeA)
		if len(reply.Answer) != 1 {
			t.Fatalf("no FakeIP reply for %s: %v", name, reply.Answer)
		}
		addr, _ := netip.AddrFromSlice(reply.Answer[0].(*dns.A).A)
		addr = addr.Unmap()
		if !netip.MustParsePrefix("198.18.0.0/15").Contains(addr) {
			t.Fatalf("not a FakeIP address: %s", addr)
		}
		return addr
	}
	fake := fakeAddress("direct.example.")
	vpn := fakeAddress("child.vpn.example.")
	if fake == vpn {
		t.Fatal("different domains share a FakeIP address")
	}
	for _, kind := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeANY} {
		if reply := query("direct.example.", kind); reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 0 {
			t.Fatalf("unexpected address hint for query %d: %v", kind, reply)
		}
	}
	other := fakeAddress("other.example.")
	if other == fake || other == vpn {
		t.Fatal("unrelated destination shares a FakeIP address")
	}
	for _, kind := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeANY} {
		if reply := query("other.example.", kind); reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 0 {
			t.Fatalf("unexpected address hint for unrelated query %d: %v", kind, reply)
		}
	}

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(4 * time.Second))
	go func() {
		if inbound, err := listener.AcceptTCP(); err == nil {
			defer inbound.Close()
			_ = inbound.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.WriteString(inbound, "local")
		}
	}()
	client, routerSide := net.Pipe()
	defer client.Close()
	defer routerSide.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	if cloud {
		for _, address := range []netip.Addr{vpn, netip.MustParseAddr("127.0.0.1")} {
			probe, router := net.Pipe()
			_ = probe.SetDeadline(time.Now().Add(time.Second))
			instance.Router().RouteConnectionEx(ctx, router,
				adapter.InboundContext{Destination: M.Socksaddr{Addr: address, Port: port}}, func(error) {})
			_, err := probe.Read(make([]byte, 1))
			probe.Close()
			router.Close()
			if err == nil {
				t.Fatal("VPN destination escaped through the direct outbound", address)
			}
		}
	}
	instance.Router().RouteConnectionEx(ctx, routerSide,
		adapter.InboundContext{Destination: M.Socksaddr{Addr: fake, Port: port}}, func(error) {})
	payload := make([]byte, 5)
	if _, err := io.ReadFull(client, payload); err != nil || string(payload) != "local" {
		t.Fatalf("restored domain did not reach the local direct outbound: %q, %v", payload, err)
	}
}

func TestDestinationFakeIPSurvivesInterruptedRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fakeip.db")
	open := func() (*cachefile.CacheFile, *fakeip.Store) {
		t.Helper()
		ctx := service.ContextWithDefaultRegistry(context.Background())
		cache := cachefile.New(ctx, option.CacheFileOptions{Enabled: true, StoreFakeIP: true, Path: path})
		if err := cache.Start(adapter.StartStateInitialize); err != nil {
			t.Fatal(err)
		}
		service.MustRegister[adapter.CacheFile](ctx, cache)
		store := fakeip.NewStore(ctx, log.NewNOPFactory().Logger(), netip.MustParsePrefix("198.18.0.0/30"), netip.Prefix{})
		if err := store.Start(); err != nil {
			_ = cache.Close()
			t.Fatal(err)
		}
		return cache, store
	}
	cache, store := open()
	first, err := store.Create("first.example", false)
	if err != nil {
		_ = cache.Close()
		t.Fatal(err)
	}
	// Close only the database, leaving no opportunity for Store.Close to
	// save allocation metadata. Repeat after a startup without DNS traffic.
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}
	cache, _ = open()
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}
	cache, store = open()
	defer cache.Close()
	if domain, found := store.Lookup(first); !found || domain != "first.example" {
		t.Fatalf("lost prior allocation: %q, %v", domain, found)
	}
	if addr, err := store.Create("second.example", false); err == nil || addr.IsValid() {
		t.Fatalf("exhausted range reused a cached address: %v, %v", addr, err)
	}
}
