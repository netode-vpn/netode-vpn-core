//go:build engine_singbox

package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	boxlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"netode.local/netcore/engine"
)

func (e *Engine) DialOutbound(ctx context.Context, outbound engine.OutboundSpec, targetAddr string, hooks engine.PlatformHooks) (net.Conn, error) {
	proxy, cleanup, err := createStandaloneOutbound(ctx, outbound, hooks)
	if err != nil {
		return nil, err
	}
	dest := M.ParseSocksaddr(targetAddr)
	if !dest.IsValid() {
		cleanup()
		return nil, fmt.Errorf("%w: invalid target address %q", engine.ErrInvalidConfig, targetAddr)
	}
	conn, err := proxy.DialContext(ctx, "tcp", dest)
	if err != nil {
		cleanup()
		return nil, err
	}
	return &ownedConn{Conn: conn, cleanup: cleanup}, nil
}

func (e *Engine) DialPacketOutbound(ctx context.Context, outbound engine.OutboundSpec, targetAddr string, hooks engine.PlatformHooks) (net.PacketConn, error) {
	proxy, cleanup, err := createStandaloneOutbound(ctx, outbound, hooks)
	if err != nil {
		return nil, err
	}
	dest := M.ParseSocksaddr(targetAddr)
	if !dest.IsValid() {
		cleanup()
		return nil, fmt.Errorf("%w: invalid target address %q", engine.ErrInvalidConfig, targetAddr)
	}
	pktConn, err := proxy.ListenPacket(ctx, dest)
	if err != nil {
		cleanup()
		return nil, err
	}
	return &ownedPacketConn{PacketConn: pktConn, cleanup: cleanup}, nil
}

func createStandaloneOutbound(ctx context.Context, spec engine.OutboundSpec, hooks engine.PlatformHooks) (adapter.Outbound, func(), error) {
	if spec.Server == "" || spec.Port == 0 || spec.Protocol == "" {
		return nil, nil, engine.ErrInvalidConfig
	}
	if spec.Protocol == engine.ProtocolWireGuard {
		return nil, nil, fmt.Errorf("%w: standalone WireGuard dial requires TUN session", engine.ErrUnsupportedProtocol)
	}
	outboundsRaw, _, err := buildOutbounds(spec)
	if err != nil {
		return nil, nil, err
	}
	if len(outboundsRaw) == 0 {
		return nil, nil, engine.ErrInvalidConfig
	}

	registry := include.OutboundRegistry()
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, registry)
	netMgr := &standaloneNetworkManager{
		finder: control.NewDefaultInterfaceFinder(),
		socketControl: func(_, _ string, raw syscall.RawConn) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if hooks == nil {
				return nil
			}
			return control.Raw(raw, func(fd uintptr) error {
				return hooks.ProtectFD(int32(fd))
			})
		},
	}
	ctx = service.ContextWith[adapter.NetworkManager](ctx, netMgr)
	obMgr := &standaloneOutboundManager{byTag: make(map[string]adapter.Outbound)}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, obMgr)

	// Create outbounds in reverse order so detour targets (e.g. shadowtls-out) exist
	// before the inner outbound ("proxy") looks them up via OutboundManager.
	var created []adapter.Outbound
	cleanupAll := func() {
		for i := len(created) - 1; i >= 0; i-- {
			if c, ok := created[i].(io.Closer); ok {
				_ = c.Close()
			}
		}
	}

	var primary adapter.Outbound
	for i := len(outboundsRaw) - 1; i >= 0; i-- {
		rawBytes, marshalErr := json.Marshal(outboundsRaw[i])
		if marshalErr != nil {
			cleanupAll()
			return nil, nil, marshalErr
		}
		var opts option.Outbound
		unmarshalErr := singjson.UnmarshalContext(ctx, rawBytes, &opts)
		clear(rawBytes)
		if unmarshalErr != nil {
			cleanupAll()
			return nil, nil, unmarshalErr
		}
		ob, createErr := registry.CreateOutbound(ctx, nil, boxlog.NewNOPFactory().Logger(), opts.Tag, opts.Type, opts.Options)
		if createErr != nil {
			cleanupAll()
			return nil, nil, createErr
		}
		created = append(created, ob)
		obMgr.byTag[opts.Tag] = ob
		if i == 0 {
			primary = ob
		}
	}
	// Start lifecycle-aware outbounds if needed (e.g. ShadowTLS dialer resolution).
	for _, stage := range []adapter.StartStage{adapter.StartStateInitialize, adapter.StartStateStart} {
		for _, ob := range created {
			if starter, ok := ob.(adapter.Lifecycle); ok {
				if err := starter.Start(stage); err != nil {
					cleanupAll()
					return nil, nil, err
				}
			}
		}
	}
	return primary, cleanupAll, nil
}

type ownedConn struct {
	net.Conn
	once    sync.Once
	cleanup func()
}

func (c *ownedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.cleanup)
	return err
}

type ownedPacketConn struct {
	net.PacketConn
	once    sync.Once
	cleanup func()
}

func (c *ownedPacketConn) Close() error {
	err := c.PacketConn.Close()
	c.once.Do(c.cleanup)
	return err
}

type standaloneOutboundManager struct {
	byTag map[string]adapter.Outbound
}

func (*standaloneOutboundManager) Start(adapter.StartStage) error { return nil }
func (*standaloneOutboundManager) Close() error                   { return nil }
func (m *standaloneOutboundManager) Outbounds() []adapter.Outbound {
	out := make([]adapter.Outbound, 0, len(m.byTag))
	for _, ob := range m.byTag {
		out = append(out, ob)
	}
	return out
}
func (m *standaloneOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	ob, ok := m.byTag[tag]
	return ob, ok
}
func (m *standaloneOutboundManager) Default() adapter.Outbound {
	if ob, ok := m.byTag[tagProxy]; ok {
		return ob
	}
	for _, ob := range m.byTag {
		return ob
	}
	return nil
}
func (*standaloneOutboundManager) Remove(string) error { return os.ErrInvalid }
func (*standaloneOutboundManager) Create(context.Context, adapter.Router, boxlog.ContextLogger, string, string, any) error {
	return os.ErrInvalid
}
func (*standaloneOutboundManager) Tag(string) (adapter.Outbound, bool) { return nil, false }

type standaloneNetworkManager struct {
	finder        control.InterfaceFinder
	socketControl control.Func
}

func (*standaloneNetworkManager) Start(adapter.StartStage) error                     { return nil }
func (*standaloneNetworkManager) Close() error                                       { return nil }
func (*standaloneNetworkManager) Initialize([]adapter.RuleSet)                       {}
func (n *standaloneNetworkManager) InterfaceFinder() control.InterfaceFinder         { return n.finder }
func (*standaloneNetworkManager) UpdateInterfaces() error                            { return nil }
func (*standaloneNetworkManager) DefaultNetworkInterface() *adapter.NetworkInterface { return nil }
func (*standaloneNetworkManager) NetworkInterfaces() []adapter.NetworkInterface      { return nil }
func (*standaloneNetworkManager) AutoDetectInterface() bool                          { return true }
func (n *standaloneNetworkManager) AutoDetectInterfaceFunc() control.Func            { return n.socketControl }
func (n *standaloneNetworkManager) ProtectFunc() control.Func                        { return n.socketControl }
func (*standaloneNetworkManager) DefaultOptions() adapter.NetworkOptions             { return adapter.NetworkOptions{} }
func (*standaloneNetworkManager) RegisterAutoRedirectOutputMark(uint32) error        { return os.ErrInvalid }
func (*standaloneNetworkManager) AutoRedirectOutputMark() uint32                     { return 0 }
func (*standaloneNetworkManager) AutoRedirectOutputMarkFunc() control.Func           { return nil }
func (*standaloneNetworkManager) NetworkMonitor() tun.NetworkUpdateMonitor           { return nil }
func (*standaloneNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor      { return nil }
func (*standaloneNetworkManager) PackageManager() tun.PackageManager                 { return nil }
func (*standaloneNetworkManager) NeedWIFIState() bool                                { return false }
func (*standaloneNetworkManager) WIFIState() adapter.WIFIState                       { return adapter.WIFIState{} }
func (*standaloneNetworkManager) UpdateWIFIState()                                   {}
func (*standaloneNetworkManager) ResetNetwork()                                      {}
