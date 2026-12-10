// Package engine defines the engine-agnostic VPN core contract (§2A.6).
//
// Import-graph invariant:
//   - Packages under common/, api/, and engine/ (root) MUST NOT import
//     github.com/sagernet/*, github.com/xtls/xray-core/*, engine/singbox,
//     or engine/xray.
//   - Concrete engine adapters live in engine/singbox (//go:build engine_singbox)
//     and engine/xray (//go:build engine_xray) and register themselves via init().
//   - engine/xray MUST NOT import any GPL/LGPL/AGPL modules (e.g. github.com/sagernet/*).
package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

var (
	ErrNoEngineRegistered  = errors.New("no VPN engine registered for this build")
	ErrEngineNotFound      = errors.New("requested VPN engine not registered")
	ErrAlreadyRunning      = errors.New("engine tunnel is already running")
	ErrUnsupportedProtocol = errors.New("protocol not supported by active engine")
	ErrInvalidConfig       = errors.New("invalid neutral engine configuration")
	ErrInvalidTunDevice    = errors.New("invalid TUN device")
	ErrSocketProtectFailed = errors.New("socket protection failed")
)

// ProtocolKind enumerates canonical protocol identifiers shared across
// ProfileBundle v3, standalone classic imports, CoreApi v2 IPC, and Mobile API v1.
type ProtocolKind string

const (
	ProtocolVLESSRealityTCP   ProtocolKind = "vless-reality-tcp"
	ProtocolVLESSRealityXHTTP ProtocolKind = "vless-reality-xhttp"
	ProtocolShadowTLSv3       ProtocolKind = "shadowtls-v3"
	ProtocolHysteria2         ProtocolKind = "hysteria2-salamander"

	// Additional protocols for universal standalone (classic) profiles.
	ProtocolVLESS       ProtocolKind = "vless"
	ProtocolVMess       ProtocolKind = "vmess"
	ProtocolTrojan      ProtocolKind = "trojan"
	ProtocolShadowsocks ProtocolKind = "shadowsocks"
	ProtocolWireGuard   ProtocolKind = "wireguard"
	ProtocolAnyTLS      ProtocolKind = "anytls"
)

// TransportKind enumerates allowed safe transports for classic and Netode profiles.
type TransportKind string

const (
	TransportTCP         TransportKind = "tcp"
	TransportWS          TransportKind = "ws"
	TransportGRPC        TransportKind = "grpc"
	TransportHTTPUpgrade TransportKind = "httpupgrade"
	TransportXHTTP       TransportKind = "xhttp"
	TransportH2          TransportKind = "h2"
	TransportUDP         TransportKind = "udp"
)

// ConnectStage reports human-mappable connection cascade stages to the UI via IPC status.
type ConnectStage string

const (
	StageNone               ConnectStage = ""
	StageResolving          ConnectStage = "RESOLVING"
	StageCheckingVLESS      ConnectStage = "CHECKING_VLESS"
	StageCheckingVLESSXHTTP ConnectStage = "CHECKING_VLESS_XHTTP"
	StageTryingShadowTLS    ConnectStage = "TRYING_SHADOWTLS"
	StageTryingHysteria2    ConnectStage = "TRYING_HYSTERIA2"
	StageProbing            ConnectStage = "PROBING"
	StageEstablishingTUN    ConnectStage = "ESTABLISHING_TUN"
	StageConnected          ConnectStage = "CONNECTED"
)

// EngineCaps describes capabilities of the active engine adapter.
// Sent in profile requests (X-Netode-Engine / X-Netode-Engine-Caps) and exposed via IPC status.
type EngineCaps struct {
	Name          string          `json:"name"`
	Version       string          `json:"version"`
	License       string          `json:"license"`
	Protocols     []ProtocolKind  `json:"protocols"`
	Transports    []TransportKind `json:"transports"`
	SupportsFakeIP bool           `json:"supports_fakeip"`
	SupportsGVisor bool           `json:"supports_gvisor"`
	SupportsShadowTLS bool        `json:"supports_shadowtls"`
	SupportsWireGuard bool        `json:"supports_wireguard"`
}

// SupportsProtocol reports whether the engine can dial the given canonical protocol.
func (c EngineCaps) SupportsProtocol(p ProtocolKind) bool {
	for _, supported := range c.Protocols {
		if supported == p {
			return true
		}
	}
	return false
}

// Stats exposes live throughput counters and session metadata for IPC status.
type Stats struct {
	UplinkBps      uint64       `json:"uplink_bps"`
	DownlinkBps    uint64       `json:"downlink_bps"`
	UplinkBytes    uint64       `json:"uplink_bytes"`
	DownlinkBytes  uint64       `json:"downlink_bytes"`
	ConnectedSince time.Time    `json:"connected_since"`
	ActiveProtocol ProtocolKind `json:"active_protocol"`
	EngineName     string       `json:"engine_name"`
}

// TunDevice describes the OS-provided TUN interface passed into Engine.Start.
// On Android, VpnService creates the TUN interface and passes its owned FD.
// FD ownership: the platform owns the FD lifecycle unless TakeOwnership is true;
// Engine.Stop must stop reading/writing before returning.
type TunDevice struct {
	FD            int      `json:"fd"`
	MTU           int      `json:"mtu"`
	Inet4Address  string   `json:"inet4_address"` // e.g. randomized RFC 6598 /30 prefix per install
	InterfaceName string   `json:"interface_name,omitempty"`
	TakeOwnership bool     `json:"take_ownership,omitempty"`
}

// PlatformHooks provides platform-specific socket protection and certificate roots
// without coupling Go core packages to Android or Apple SDKs.
type PlatformHooks interface {
	// ProtectFD marks a raw socket file descriptor to bypass the active VPN TUN (VpnService.protect).
	ProtectFD(fd int32) error
	// BindCurrentFD binds a socket to the active VPN interface when explicitly comparing current tunnel.
	BindCurrentFD(fd int32) error
	// SystemCertificatesPEM returns trusted system root CAs in PEM format.
	SystemCertificatesPEM() string
	// OnStageChanged optionally receives cascade stage transitions during Start.
	OnStageChanged(stage ConnectStage)
}

// HostResolver may optionally be implemented by PlatformHooks to resolve hostnames
// strictly over the active physical network (e.g. Android Network.getAllByName),
// bypassing VPN TUN FakeIP DNS when the VPN app's own UID stays included in the tunnel.
type HostResolver interface {
	ResolveHost(host string) ([]string, error)
}

// Engine is the unified abstraction over sing-box (GPLv3) and Xray-core (MPL-2.0).
//
// Invariants:
//   - No engine implementation may open localhost listening ports (no SOCKS/HTTP/mixed/API/gRPC listeners).
//   - Start and Stop must be thread-safe and serialized.
//   - DialOutbound and DialPacketOutbound must work independently of Start/TUN
//     so Fetch, Probe, and classic batch URL-test can operate while VPN is stopped.
type Engine interface {
	// Name returns canonical engine identifier: "singbox" or "xray".
	Name() string
	// Version returns upstream engine version string.
	Version() string
	// Caps returns the full capability advertisement of this engine.
	Caps() EngineCaps
	// SupportedProtocols returns the canonical protocols supported by this engine.
	SupportedProtocols() []ProtocolKind
	// ComposeConfig converts a validated NeutralConfig into engine-native configuration bytes.
	// Used for golden tests, sanitizer verification, and TUN startup.
	ComposeConfig(cfg NeutralConfig) ([]byte, error)
	// Start attaches the engine to tun and starts packet forwarding using cfg.
	Start(ctx context.Context, tun TunDevice, cfg NeutralConfig, hooks PlatformHooks) error
	// Stop stops the active tunnel and releases all goroutines/sockets. Safe to call repeatedly.
	Stop() error
	// DialOutbound dials a TCP destination through a single validated OutboundSpec without TUN.
	DialOutbound(ctx context.Context, outbound OutboundSpec, targetAddr string, hooks PlatformHooks) (net.Conn, error)
	// DialPacketOutbound opens a UDP datagram socket through a single validated OutboundSpec without TUN.
	DialPacketOutbound(ctx context.Context, outbound OutboundSpec, targetAddr string, hooks PlatformHooks) (net.PacketConn, error)
	// Stats returns live uplink/downlink bps, byte totals, and connected_since timestamp.
	Stats() Stats
}

// Factory creates a fresh Engine instance.
type Factory func() Engine

var (
	registryMu      sync.RWMutex
	registry        = map[string]Factory{}
	defaultEngineID string
)

// Register registers an engine adapter factory under name ("singbox" or "xray").
// Typically called from init() in engine/singbox or engine/xray.
func Register(name string, factory Factory) {
	if name == "" || factory == nil {
		panic("engine.Register: name and factory must be non-empty")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[name] = factory
	if defaultEngineID == "" || name == "singbox" {
		defaultEngineID = name
	}
}

// Default instantiates the default registered engine for the active build tag.
func Default() (Engine, error) {
	registryMu.RLock()
	id := defaultEngineID
	factory := registry[id]
	registryMu.RUnlock()
	if factory == nil {
		return nil, ErrNoEngineRegistered
	}
	return factory(), nil
}

// ByName instantiates a specific registered engine by canonical name.
func ByName(name string) (Engine, error) {
	registryMu.RLock()
	factory := registry[name]
	registryMu.RUnlock()
	if factory == nil {
		return nil, fmt.Errorf("%w: %s", ErrEngineNotFound, name)
	}
	return factory(), nil
}

// Registered returns sorted canonical names of all engines compiled into this binary.
func Registered() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
