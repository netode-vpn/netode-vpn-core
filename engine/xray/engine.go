//go:build engine_xray

// Package xray implements the engine.Engine adapter backed by Xray-core (MPL-2.0)
// and the pure Apache-2.0 netcore/tun gVisor adapter.
//
// Zero external inbounds, zero API/gRPC listeners, zero direct GPL imports.
package xray

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/core"
	xnet "github.com/xtls/xray-core/common/net"
	xdns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"

	// Register strictly client-side Xray core features (NO commander/api, NO reverse,
	// NO dokodemo inbound, NO shadowsocks_2022). Socks/HTTP inbounds are instantiated
	// ONLY when the user explicitly opts into LAN VPN sharing (disabled by default).
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/dns/fakedns"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/shadowsocks"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/proxy/wireguard"
	_ "github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"

	"netode.local/netcore/engine"
	"netode.local/netcore/tun"
)

func init() {
	engine.Register("xray", func() engine.Engine { return New() })
}

var (
	protectHookMu       sync.RWMutex
	tunnelProtectHook   engine.PlatformHooks
	fallbackProtectHook engine.PlatformHooks
	registerCtrlOnce    sync.Once
	fakeIPv4Prefix      = netip.MustParsePrefix(engine.DefaultFakeIPv4Range)
)

func installGlobalProtectController(hooks engine.PlatformHooks, forTunnel bool) {
	protectHookMu.Lock()
	if forTunnel {
		tunnelProtectHook = hooks
	} else {
		fallbackProtectHook = hooks
	}
	protectHookMu.Unlock()

	registerCtrlOnce.Do(func() {
		internet.UseAlternativeSystemDialer(&protectedSystemDialer{})
	})
}

func clearTunnelProtectController() {
	protectHookMu.Lock()
	tunnelProtectHook = nil
	protectHookMu.Unlock()
}

func currentProtectHooks() (engine.PlatformHooks, engine.HostResolver) {
	protectHookMu.RLock()
	th := tunnelProtectHook
	fh := fallbackProtectHook
	protectHookMu.RUnlock()

	h := th
	if h == nil {
		h = fh
	}
	var resolver engine.HostResolver
	if r, ok := th.(engine.HostResolver); ok && r != nil {
		resolver = r
	} else if r, ok := fh.(engine.HostResolver); ok && r != nil {
		resolver = r
	}
	return h, resolver
}

func isFakeIPv4(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		addr, ok := netip.AddrFromSlice(ip4)
		return ok && fakeIPv4Prefix.Contains(addr)
	}
	return false
}

// protectedSystemDialer replaces Xray's DefaultSystemDialer so outbound sockets
// always bypass TUN via ProtectFD and resolve hostnames strictly on the physical
// network via HostResolver (preventing Android netd FakeIP feedback loops when
// the VPN app's own UID stays included in the tunnel).
type protectedSystemDialer struct{}

func (d *protectedSystemDialer) DestIpAddress() net.IP {
	return nil
}

func (d *protectedSystemDialer) resolveCandidates(ctx context.Context, dest xnet.Destination, resolver engine.HostResolver) ([]net.IP, error) {
	if dest.Address.Family().IsIP() {
		ip := dest.Address.IP()
		if isFakeIPv4(ip) {
			return nil, fmt.Errorf("refusing to dial FakeIP %s directly", ip.String())
		}
		return []net.IP{ip}, nil
	}
	if !dest.Address.Family().IsDomain() {
		return nil, fmt.Errorf("unsupported destination address %v", dest.Address)
	}
	domain := dest.Address.Domain()
	var v4, v6 []net.IP
	addCandidate := func(ip net.IP) {
		if ip == nil || isFakeIPv4(ip) {
			return
		}
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4)
		} else {
			v6 = append(v6, ip)
		}
	}

	if resolver != nil {
		rawIPs, err := resolver.ResolveHost(domain)
		if err != nil {
			return nil, fmt.Errorf("physical DNS resolution failed for %s: %w", domain, err)
		}
		for _, raw := range rawIPs {
			addCandidate(net.ParseIP(strings.TrimSpace(raw)))
		}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
		if err != nil {
			return nil, fmt.Errorf("system DNS resolution failed for %s: %w", domain, err)
		}
		for _, a := range addrs {
			addCandidate(a.IP)
		}
	}

	candidates := append(v4, v6...)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no routable non-FakeIP address for %s", domain)
	}
	if len(candidates) > 4 {
		candidates = candidates[:4]
	}
	return candidates, nil
}

func (d *protectedSystemDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (net.Conn, error) {
	h, resolver := currentProtectHooks()
	candidates, err := d.resolveCandidates(ctx, dest, resolver)
	if err != nil {
		return nil, err
	}

	ctrl := func(_, _ string, conn syscall.RawConn) error {
		if h == nil {
			return nil
		}
		var protectErr error
		if ctrlErr := conn.Control(func(fd uintptr) {
			protectErr = h.ProtectFD(int32(fd))
		}); ctrlErr != nil {
			return ctrlErr
		}
		return protectErr
	}

	if dest.Network == xnet.Network_UDP {
		targetIP := candidates[0]
		udpDest := &net.UDPAddr{IP: targetIP, Port: int(dest.Port)}
		bindAddr := "0.0.0.0:0"
		if targetIP.To4() == nil {
			bindAddr = "[::]:0"
		}
		if src != nil && src.Family().IsIP() {
			bindAddr = net.JoinHostPort(src.IP().String(), "0")
		}
		lc := net.ListenConfig{Control: ctrl}
		pc, err := lc.ListenPacket(ctx, "udp", bindAddr)
		if err != nil {
			return nil, err
		}
		return &internet.PacketConnWrapper{
			PacketConn: pc,
			Dest:       udpDest,
		}, nil
	}

	var localAddr net.Addr
	if src != nil && src.Family().IsIP() {
		localAddr = &net.TCPAddr{IP: src.IP(), Port: 0}
	}
	dialer := &net.Dialer{
		Timeout:   16 * time.Second,
		LocalAddr: localAddr,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     45 * time.Second,
			Interval: 45 * time.Second,
			Count:    -1,
		},
		Control: ctrl,
	}

	var lastErr error
	for _, ip := range candidates {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(dest.Port)))
		conn, dialErr := dialer.DialContext(ctx, "tcp", addr)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

type Engine struct {
	mu             sync.Mutex
	instance       *core.Instance
	tunStack       *tun.Stack
	cancelStats    context.CancelFunc
	connectedSince time.Time
	activeProtocol engine.ProtocolKind
	uplinkBytes    atomic.Uint64
	downlinkBytes  atomic.Uint64
	uplinkBps      atomic.Uint64
	downlinkBps    atomic.Uint64
}

func New() *Engine {
	return &Engine{}
}

func (e *Engine) Name() string { return "xray" }

func (e *Engine) Version() string { return core.Version() }

func (e *Engine) Caps() engine.EngineCaps {
	return engine.EngineCaps{
		Name:    "xray",
		Version: core.Version(),
		License: "MPL-2.0",
		Protocols: []engine.ProtocolKind{
			engine.ProtocolVLESSRealityTCP,
			engine.ProtocolVLESSRealityXHTTP,
			engine.ProtocolHysteria2,
			engine.ProtocolVLESS,
			engine.ProtocolVMess,
			engine.ProtocolTrojan,
			engine.ProtocolShadowsocks,
			engine.ProtocolWireGuard,
		},
		Transports: []engine.TransportKind{
			engine.TransportTCP,
			engine.TransportWS,
			engine.TransportGRPC,
			engine.TransportHTTPUpgrade,
			engine.TransportXHTTP,
			engine.TransportH2,
			engine.TransportUDP,
		},
		SupportsFakeIP:    true,
		SupportsGVisor:    true,
		SupportsShadowTLS: false, // D5: ShadowTLS unavailable on Xray
		SupportsWireGuard: true,
	}
}

func (e *Engine) SupportedProtocols() []engine.ProtocolKind {
	return e.Caps().Protocols
}

func (e *Engine) ComposeConfig(cfg engine.NeutralConfig) ([]byte, error) {
	return composeXrayConfig(cfg)
}

func (e *Engine) Start(ctx context.Context, tunDev engine.TunDevice, cfg engine.NeutralConfig, hooks engine.PlatformHooks) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.instance != nil {
		return engine.ErrAlreadyRunning
	}
	if tunDev.FD < 0 {
		return engine.ErrInvalidTunDevice
	}
	if tunDev.MTU > 0 {
		cfg.MTU = tunDev.MTU
	}
	if tunDev.Inet4Address != "" {
		cfg.TunAddress = tunDev.Inet4Address
	}

	rawJSON, err := composeXrayConfig(cfg)
	if err != nil {
		return err
	}
	if hooks != nil {
		hooks.OnStageChanged(engine.StageEstablishingTUN)
	}
	installGlobalProtectController(hooks, true)

	pbCfg, err := serial.LoadJSONConfig(bytes.NewReader(rawJSON))
	clear(rawJSON)
	if err != nil {
		return fmt.Errorf("%w: xray config load failed: %v", engine.ErrInvalidConfig, err)
	}
	instance, err := core.New(pbCfg)
	if err != nil {
		return fmt.Errorf("xray core init failed: %w", err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return fmt.Errorf("xray core start failed: %w", err)
	}

	handler := &xrayTunHandler{
		instance:   instance,
		rejectIPv6: cfg.Routing.RejectIPv6,
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = engine.DefaultMTU
	}
	tunStack, err := tun.NewFromFD(tunDev.FD, tun.Options{
		MTU:          uint32(mtu),
		Inet4Address: cfg.TunAddress,
		RejectIPv6:   cfg.Routing.RejectIPv6,
	}, handler)
	if err != nil {
		_ = instance.Close()
		return err
	}

	e.uplinkBytes.Store(0)
	e.downlinkBytes.Store(0)
	e.uplinkBps.Store(0)
	e.downlinkBps.Store(0)

	statsCtx, cancelStats := context.WithCancel(context.Background())
	e.instance = instance
	e.tunStack = tunStack
	e.cancelStats = cancelStats
	e.connectedSince = time.Now().UTC()
	e.activeProtocol = cfg.Outbound.Protocol
	go e.sampleRates(statsCtx, tunStack)

	if hooks != nil {
		hooks.OnStageChanged(engine.StageConnected)
	}
	return nil
}

func (e *Engine) sampleRates(ctx context.Context, st *tun.Stack) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var prevUp, prevDown uint64
	for {
		select {
		case <-ctx.Done():
			e.uplinkBps.Store(0)
			e.downlinkBps.Store(0)
			return
		case <-ticker.C:
			curUp, curDown := st.Stats()
			e.uplinkBytes.Store(curUp)
			e.downlinkBytes.Store(curDown)
			if curUp >= prevUp {
				e.uplinkBps.Store((curUp - prevUp) * 8)
			}
			if curDown >= prevDown {
				e.downlinkBps.Store((curDown - prevDown) * 8)
			}
			prevUp = curUp
			prevDown = curDown
		}
	}
}

func (e *Engine) Stop() error {
	e.mu.Lock()
	instance := e.instance
	st := e.tunStack
	cancel := e.cancelStats
	e.instance = nil
	e.tunStack = nil
	e.cancelStats = nil
	e.connectedSince = time.Time{}
	e.activeProtocol = ""
	e.uplinkBps.Store(0)
	e.downlinkBps.Store(0)
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var firstErr error
	if st != nil {
		if err := st.Close(); err != nil {
			firstErr = err
		}
	}
	if instance != nil {
		if err := instance.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	clearTunnelProtectController()
	return firstErr
}

func (e *Engine) Stats() engine.Stats {
	e.mu.Lock()
	since := e.connectedSince
	proto := e.activeProtocol
	e.mu.Unlock()
	return engine.Stats{
		UplinkBps:      e.uplinkBps.Load(),
		DownlinkBps:    e.downlinkBps.Load(),
		UplinkBytes:    e.uplinkBytes.Load(),
		DownlinkBytes:  e.downlinkBytes.Load(),
		ConnectedSince: since,
		ActiveProtocol: proto,
		EngineName:     "xray",
	}
}

func (e *Engine) DialOutbound(ctx context.Context, outbound engine.OutboundSpec, targetAddr string, hooks engine.PlatformHooks) (net.Conn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	dest, err := parseXrayDest(xnet.Network_TCP, targetAddr)
	if err != nil {
		return nil, err
	}
	inst, err := startEphemeralXray(outbound, hooks)
	if err != nil {
		return nil, err
	}
	connCtx, cancelConn := context.WithCancel(context.Background())
	conn, err := core.Dial(connCtx, inst, dest)
	if err != nil {
		cancelConn()
		_ = inst.Close()
		return nil, err
	}
	return &ephemeralXrayConn{Conn: conn, inst: inst, cancel: cancelConn}, nil
}

func (e *Engine) DialPacketOutbound(ctx context.Context, outbound engine.OutboundSpec, targetAddr string, hooks engine.PlatformHooks) (net.PacketConn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if _, err := parseXrayDest(xnet.Network_UDP, targetAddr); err != nil {
		return nil, err
	}
	inst, err := startEphemeralXray(outbound, hooks)
	if err != nil {
		return nil, err
	}
	connCtx, cancelConn := context.WithCancel(context.Background())
	pc, err := core.DialUDP(connCtx, inst)
	if err != nil {
		cancelConn()
		_ = inst.Close()
		return nil, err
	}
	return &ephemeralXrayPacketConn{PacketConn: pc, inst: inst, cancel: cancelConn}, nil
}

func startEphemeralXray(outbound engine.OutboundSpec, hooks engine.PlatformHooks) (*core.Instance, error) {
	raw, err := composeSingleOutboundXrayConfig(outbound)
	if err != nil {
		return nil, err
	}
	installGlobalProtectController(hooks, false)
	pbCfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	clear(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", engine.ErrInvalidConfig, err)
	}
	inst, err := core.New(pbCfg)
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return inst, nil
}

func parseXrayDest(network xnet.Network, targetAddr string) (xnet.Destination, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return xnet.Destination{}, fmt.Errorf("%w: invalid target %q", engine.ErrInvalidConfig, targetAddr)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return xnet.Destination{}, fmt.Errorf("%w: invalid target port %q", engine.ErrInvalidConfig, portStr)
	}
	return xnet.Destination{
		Network: network,
		Address: xnet.ParseAddress(host),
		Port:    xnet.Port(port),
	}, nil
}

type ephemeralXrayConn struct {
	net.Conn
	once   sync.Once
	inst   *core.Instance
	cancel context.CancelFunc
}

func (c *ephemeralXrayConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		_ = c.inst.Close()
	})
	return err
}

type ephemeralXrayPacketConn struct {
	net.PacketConn
	once   sync.Once
	inst   *core.Instance
	cancel context.CancelFunc
}

func (c *ephemeralXrayPacketConn) Close() error {
	err := c.PacketConn.Close()
	c.once.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		_ = c.inst.Close()
	})
	return err
}

// xrayTunHandler bridges netcore/tun gVisor streams and FakeIP DNS directly into Xray's core dispatcher.
type xrayTunHandler struct {
	instance   *core.Instance
	rejectIPv6 bool
}

func (h *xrayTunHandler) resolveTarget(dstAddr string) (xnet.Address, xnet.Port, error) {
	host, portStr, err := net.SplitHostPort(dstAddr)
	if err != nil {
		return nil, 0, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, 0, fmt.Errorf("invalid port %q", portStr)
	}
	// Recover original domain name from Xray's FakeDNS engine when destination is inside 198.18.0.0/15!
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil && netip.MustParsePrefix(engine.DefaultFakeIPv4Range).Contains(ip) {
		if fde, ok := h.instance.GetFeature((*xdns.FakeDNSEngine)(nil)).(xdns.FakeDNSEngine); ok && fde != nil {
			if domain := fde.GetDomainFromFakeDNS(xnet.ParseAddress(host)); domain != "" {
				return xnet.DomainAddress(domain), xnet.Port(port), nil
			}
		}
	}
	return xnet.ParseAddress(host), xnet.Port(port), nil
}

func (h *xrayTunHandler) DialTCP(ctx context.Context, dstAddr string) (net.Conn, error) {
	addr, port, err := h.resolveTarget(dstAddr)
	if err != nil {
		return nil, err
	}
	return core.Dial(ctx, h.instance, xnet.Destination{
		Network: xnet.Network_TCP,
		Address: addr,
		Port:    port,
	})
}

func (h *xrayTunHandler) DialUDP(ctx context.Context, dstAddr string) (net.PacketConn, error) {
	if _, _, err := h.resolveTarget(dstAddr); err != nil {
		return nil, err
	}
	return core.DialUDP(ctx, h.instance)
}

func (h *xrayTunHandler) HandleDNS(_ context.Context, query []byte) ([]byte, error) {
	req := new(dns.Msg)
	if err := req.Unpack(query); err != nil {
		return nil, err
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true

	if len(req.Question) == 0 {
		return resp.Pack()
	}
	q := req.Question[0]
	domain := strings.TrimSuffix(strings.ToLower(q.Name), ".")

	// Suppress AAAA/HTTPS/SVCB when IPv6 is rejected so clients reliably use FakeIP A records.
	if h.rejectIPv6 && (q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeHTTPS || q.Qtype == dns.TypeSVCB) {
		return resp.Pack()
	}

	if q.Qtype == dns.TypeA {
		if fde, ok := h.instance.GetFeature((*xdns.FakeDNSEngine)(nil)).(xdns.FakeDNSEngine); ok && fde != nil {
			addrs := fde.GetFakeIPForDomain(domain)
			for _, a := range addrs {
				if ip4 := a.IP().To4(); ip4 != nil {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   ip4,
					})
				}
			}
			if len(resp.Answer) > 0 {
				return resp.Pack()
			}
		}
		if client, ok := h.instance.GetFeature(xdns.ClientType()).(xdns.Client); ok && client != nil {
			ips, _, err := client.LookupIP(domain, xdns.IPOption{IPv4Enable: true, IPv6Enable: false, FakeEnable: true})
			if err == nil {
				for _, ip := range ips {
					if ip4 := ip.To4(); ip4 != nil {
						resp.Answer = append(resp.Answer, &dns.A{
							Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
							A:   ip4,
						})
					}
				}
			}
		}
	}
	return resp.Pack()
}
