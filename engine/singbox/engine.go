//go:build engine_singbox

// Package singbox implements the engine.Engine adapter backed by sing-box (GPLv3).
package singbox

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"netode.local/netcore/engine"
)

func init() {
	engine.Register("singbox", func() engine.Engine { return New() })
}

type Engine struct {
	mu             sync.Mutex
	instance       *box.Box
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

func (e *Engine) Name() string { return "singbox" }

func (e *Engine) Version() string { return C.Version }

func (e *Engine) Caps() engine.EngineCaps {
	return engine.EngineCaps{
		Name:    "singbox",
		Version: C.Version,
		License: "GPL-3.0-or-later",
		Protocols: []engine.ProtocolKind{
			engine.ProtocolVLESSRealityTCP,
			engine.ProtocolVLESSRealityXHTTP,
			engine.ProtocolShadowTLSv3,
			engine.ProtocolHysteria2,
			engine.ProtocolVLESS,
			engine.ProtocolVMess,
			engine.ProtocolTrojan,
			engine.ProtocolShadowsocks,
			engine.ProtocolWireGuard,
			engine.ProtocolAnyTLS,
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
		SupportsShadowTLS: true,
		SupportsWireGuard: true,
	}
}

func (e *Engine) SupportedProtocols() []engine.ProtocolKind {
	return e.Caps().Protocols
}

func (e *Engine) ComposeConfig(cfg engine.NeutralConfig) ([]byte, error) {
	return composeSingBoxConfig(cfg)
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
	rawConfig, err := composeSingBoxConfig(cfg)
	if err != nil {
		return err
	}

	if hooks != nil {
		hooks.OnStageChanged(engine.StageEstablishingTUN)
	}

	boxCtx := include.Context(ctx)
	platform := &enginePlatformInterface{tunDev: tunDev, hooks: hooks}
	boxCtx = service.ContextWith[adapter.PlatformInterface](boxCtx, platform)

	options, err := singjson.UnmarshalExtendedContext[option.Options](boxCtx, rawConfig)
	clear(rawConfig)
	if err != nil {
		return fmt.Errorf("%w: %v", engine.ErrInvalidConfig, err)
	}

	instance, err := box.New(box.Options{
		Context: boxCtx,
		Options: options,
	})
	if err != nil {
		return err
	}

	e.uplinkBytes.Store(0)
	e.downlinkBytes.Store(0)
	e.uplinkBps.Store(0)
	e.downlinkBps.Store(0)

	instance.Router().AppendTracker(&trafficTracker{
		up:   &e.uplinkBytes,
		down: &e.downlinkBytes,
	})

	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return err
	}

	statsCtx, cancelStats := context.WithCancel(context.Background())
	e.instance = instance
	e.cancelStats = cancelStats
	e.connectedSince = time.Now().UTC()
	e.activeProtocol = cfg.Outbound.Protocol
	go e.sampleRates(statsCtx)

	if hooks != nil {
		hooks.OnStageChanged(engine.StageConnected)
	}
	return nil
}

func (e *Engine) sampleRates(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	prevUp := e.uplinkBytes.Load()
	prevDown := e.downlinkBytes.Load()
	for {
		select {
		case <-ctx.Done():
			e.uplinkBps.Store(0)
			e.downlinkBps.Store(0)
			return
		case <-ticker.C:
			curUp := e.uplinkBytes.Load()
			curDown := e.downlinkBytes.Load()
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
	cancel := e.cancelStats
	e.instance = nil
	e.cancelStats = nil
	e.connectedSince = time.Time{}
	e.activeProtocol = ""
	e.uplinkBps.Store(0)
	e.downlinkBps.Store(0)
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if instance != nil {
		return instance.Close()
	}
	return nil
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
		EngineName:     "singbox",
	}
}

type trafficTracker struct {
	up   *atomic.Uint64
	down *atomic.Uint64
}

func (t *trafficTracker) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	return bufio.NewCounterConn(conn, []N.CountFunc{func(n int64) {
		if n > 0 {
			t.down.Add(uint64(n))
		}
	}}, []N.CountFunc{func(n int64) {
		if n > 0 {
			t.up.Add(uint64(n))
		}
	}})
}

func (t *trafficTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	return bufio.NewCounterPacketConn(conn, []N.CountFunc{func(n int64) {
		if n > 0 {
			t.down.Add(uint64(n))
		}
	}}, []N.CountFunc{func(n int64) {
		if n > 0 {
			t.up.Add(uint64(n))
		}
	}})
}

type enginePlatformInterface struct {
	tunDev engine.TunDevice
	hooks  engine.PlatformHooks
}

func (*enginePlatformInterface) Initialize(adapter.NetworkManager) error { return nil }
func (p *enginePlatformInterface) UsePlatformAutoDetectInterfaceControl() bool {
	return p.hooks != nil
}
func (p *enginePlatformInterface) AutoDetectInterfaceControl(fd int) error {
	if p.hooks == nil {
		return nil
	}
	return p.hooks.ProtectFD(int32(fd))
}
func (*enginePlatformInterface) UsePlatformInterface() bool { return true }
func (p *enginePlatformInterface) OpenInterface(options *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	options.FileDescriptor = p.tunDev.FD
	if p.tunDev.InterfaceName != "" {
		options.Name = p.tunDev.InterfaceName
	}
	return tun.New(*options)
}
func (*enginePlatformInterface) UsePlatformDefaultInterfaceMonitor() bool { return false }
func (*enginePlatformInterface) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return nil
}
func (*enginePlatformInterface) UsePlatformNetworkInterfaces() bool                     { return false }
func (*enginePlatformInterface) NetworkInterfaces() ([]adapter.NetworkInterface, error) { return nil, nil }
func (*enginePlatformInterface) UnderNetworkExtension() bool                            { return false }
func (*enginePlatformInterface) NetworkExtensionIncludeAllNetworks() bool               { return false }
func (*enginePlatformInterface) ClearDNSCache()                                         {}
func (*enginePlatformInterface) RequestPermissionForWIFIState() error                   { return nil }
func (*enginePlatformInterface) ReadWIFIState() adapter.WIFIState                       { return adapter.WIFIState{} }
func (p *enginePlatformInterface) SystemCertificates() []string {
	if p.hooks == nil {
		return nil
	}
	pem := p.hooks.SystemCertificatesPEM()
	if pem == "" {
		return nil
	}
	return []string{pem}
}
func (*enginePlatformInterface) UsePlatformConnectionOwnerFinder() bool { return false }
func (*enginePlatformInterface) FindConnectionOwner(*adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, nil
}
func (*enginePlatformInterface) UsePlatformWIFIMonitor() bool                     { return false }
func (*enginePlatformInterface) UsePlatformNotification() bool                    { return false }
func (*enginePlatformInterface) SendNotification(*adapter.Notification) error     { return nil }
func (*enginePlatformInterface) MyInterfaceAddress() []netip.Addr                 { return nil }
