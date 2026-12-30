package engine

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	// DefaultFakeIPv4Range is mandatory for both sing-box and Xray (field-verified):
	// prevents local DNS poisoning from breaking FCM, YouTube, Wikipedia, GitHub API.
	DefaultFakeIPv4Range = "198.18.0.0/15"
	MinMTU               = 1280
	MaxMTU               = 1500
	DefaultMTU           = 1400
	DefaultLANProxyPort  = 10808
	MinLANProxyPort      = 1024
	MaxLANProxyPort      = 65535
)

// LanProxySpec configures an opt-in LAN proxy listener (disabled by default)
// for sharing the active VPN tunnel with devices on the same Wi-Fi/Hotspot LAN.
type LanProxySpec struct {
	Enabled bool `json:"enabled"`
	Port    int  `json:"port"`
}

// HTTPPort returns the secondary HTTP port used by engines without a single-port
// mixed inbound (such as Xray). Keeps port within [MinLANProxyPort, MaxLANProxyPort].
func (s LanProxySpec) HTTPPort() int {
	if s.Port >= MaxLANProxyPort {
		return s.Port - 1
	}
	return s.Port + 1
}

// NeutralConfig is the single engine-neutral tunnel configuration produced by
// common/profile, common/subscription, and common/routing and consumed by
// engine/singbox and engine/xray adapters.
type NeutralConfig struct {
	ProfileKind string        `json:"profile_kind"` // "account" | "netode_link" | "classic"
	ProfileID   string        `json:"profile_id"`
	Outbound    OutboundSpec  `json:"outbound"`
	DNS         DNSSpec       `json:"dns"`
	Routing     RoutingConfig `json:"routing"`
	MTU         int           `json:"mtu"`
	AllowLAN    bool          `json:"allow_lan"`
	LanProxy    *LanProxySpec `json:"lan_proxy,omitempty"`
	StrictMode  bool          `json:"strict_mode"`
	TunAddress  string        `json:"tun_address"` // randomized /30 per installation
}

// OutboundSpec is the sanitized, engine-neutral representation of a single proxy outbound.
type OutboundSpec struct {
	Tag         string           `json:"tag"`
	Protocol    ProtocolKind     `json:"protocol"`
	Server      string           `json:"server"`
	Port        uint16           `json:"port"`
	VLESS       *VLESSSpec       `json:"vless,omitempty"`
	VMess       *VMessSpec       `json:"vmess,omitempty"`
	Trojan      *TrojanSpec      `json:"trojan,omitempty"`
	Shadowsocks *ShadowsocksSpec `json:"shadowsocks,omitempty"`
	ShadowTLS   *ShadowTLSSpec   `json:"shadowtls,omitempty"`
	Hysteria2   *Hysteria2Spec   `json:"hysteria2,omitempty"`
	WireGuard   *WireGuardSpec   `json:"wireguard,omitempty"`
	AnyTLS      *AnyTLSSpec      `json:"anytls,omitempty"`
	TLS         *TLSSpec         `json:"tls,omitempty"`
	Transport   *TransportSpec   `json:"transport,omitempty"`
}

type VLESSSpec struct {
	UUID           string `json:"uuid"`
	Flow           string `json:"flow,omitempty"`
	PacketEncoding string `json:"packet_encoding,omitempty"`
}

type VMessSpec struct {
	UUID     string `json:"uuid"`
	Security string `json:"security"`
}

type TrojanSpec struct {
	Password string `json:"password"`
}

type ShadowsocksSpec struct {
	Method   string `json:"method"`
	Password string `json:"password"`
}

type ShadowTLSSpec struct {
	Version       int    `json:"version"`        // must be 3
	Password      string `json:"password"`
	ServerName    string `json:"server_name"`
	InnerProtocol string `json:"inner_protocol"` // "trojan" | "shadowsocks"
	InnerPassword string `json:"inner_password"`
	InnerMethod   string `json:"inner_method,omitempty"`
}

type Hysteria2Spec struct {
	Password     string   `json:"password"`
	ServerName   string   `json:"server_name"`
	ObfsType     string   `json:"obfs_type,omitempty"` // "" or "salamander"
	ObfsPassword string   `json:"obfs_password,omitempty"`
	UpMbps       int      `json:"up_mbps,omitempty"`
	DownMbps     int      `json:"down_mbps,omitempty"`
	ALPN         []string `json:"alpn,omitempty"`
}

type WireGuardSpec struct {
	PrivateKey    string   `json:"private_key"`
	PeerPublicKey string   `json:"peer_public_key"`
	PreSharedKey  string   `json:"pre_shared_key,omitempty"`
	LocalAddress  []string `json:"local_address"`
	Reserved      []uint8  `json:"reserved,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
}

type AnyTLSSpec struct {
	Password string `json:"password"`
}

type TLSSpec struct {
	Enabled     bool         `json:"enabled"`
	ServerName  string       `json:"server_name,omitempty"`
	ALPN        []string     `json:"alpn,omitempty"`
	Fingerprint string       `json:"fingerprint,omitempty"` // whitelisted uTLS fingerprint
	Reality     *RealitySpec `json:"reality,omitempty"`
}

type RealitySpec struct {
	PublicKey string `json:"public_key"`
	ShortID   string `json:"short_id,omitempty"`
	SpiderX   string `json:"spider_x,omitempty"`
}

type TransportSpec struct {
	Type        TransportKind `json:"type"` // ws | grpc | httpupgrade | xhttp | h2
	Path        string        `json:"path,omitempty"`
	Host        string        `json:"host,omitempty"`
	ServiceName string        `json:"service_name,omitempty"`
	EarlyData   int           `json:"early_data,omitempty"`
	Mode        string        `json:"mode,omitempty"` // xhttp mode: auto | packet-up | stream-up | stream-one
}

// DNSSpec configures FakeIP + system/protected direct bootstrap DNS.
// Critical constraint (GEMINI.md §5): open udp://1.1.1.1:53 or tcp://1.1.1.1:53
// is FORBIDDEN because mobile carriers (Telcel, RU ISPs) silently drop external port 53.
type DNSSpec struct {
	FakeIPEnabled   bool   `json:"fakeip_enabled"`
	FakeIPv4Range   string `json:"fakeip_ipv4_range"` // must be 198.18.0.0/15
	DirectResolver  string `json:"direct_resolver"`   // "local" (system DNS) or protected DoH URL
	TunnelResolver  string `json:"tunnel_resolver"`   // resolver reached strictly over proxy
}

// RoutingConfig describes engine-neutral split-tunneling rules (no engine JSON).
type RoutingConfig struct {
	RussianDirectEnabled bool              `json:"russian_direct_enabled"`
	DirectDomainSuffixes []string          `json:"direct_domain_suffixes,omitempty"`
	DirectDomainKeywords []string          `json:"direct_domain_keywords,omitempty"`
	DirectCIDRs          []string          `json:"direct_cidrs,omitempty"`
	ProxyDomainSuffixes  []string          `json:"proxy_domain_suffixes,omitempty"`
	ProxyCIDRs           []string          `json:"proxy_cidrs,omitempty"`
	CustomRules          []DestinationRule `json:"custom_rules,omitempty"`
	RejectIPv6           bool              `json:"reject_ipv6"`
}

type DestinationRule struct {
	MatchType string `json:"match_type"` // "domain" | "domain_suffix" | "ip_cidr"
	Value     string `json:"value"`
	Action    string `json:"action"` // "direct" | "proxy"
}

// CascadePolicy defines protocol fallback order and timing budgets (§7.2, ProfileBundle v3).
type CascadePolicy struct {
	DefaultOrder          []ProtocolKind `json:"default_order"`
	MobileOrder           []ProtocolKind `json:"mobile_order,omitempty"`
	WiFiOrder             []ProtocolKind `json:"wifi_order,omitempty"`
	FirstAttemptTimeoutMs int            `json:"first_attempt_timeout_ms"`
	TotalBudgetMs         int            `json:"total_budget_ms"`
	PreferTCPOnMobile     bool           `json:"prefer_tcp_on_mobile"`
}

// ValidateNeutralConfig verifies universal safety invariants before handing
// a NeutralConfig to any engine adapter.
func ValidateNeutralConfig(cfg NeutralConfig) error {
	if cfg.Outbound.Server == "" || cfg.Outbound.Port == 0 || cfg.Outbound.Protocol == "" {
		return fmt.Errorf("%w: incomplete outbound", ErrInvalidConfig)
	}
	if cfg.MTU != 0 && (cfg.MTU < MinMTU || cfg.MTU > MaxMTU) {
		return fmt.Errorf("%w: mtu %d out of [%d,%d]", ErrInvalidConfig, cfg.MTU, MinMTU, MaxMTU)
	}
	if !cfg.DNS.FakeIPEnabled || cfg.DNS.FakeIPv4Range != DefaultFakeIPv4Range {
		return fmt.Errorf("%w: FakeIP (%s) is mandatory", ErrInvalidConfig, DefaultFakeIPv4Range)
	}
	if isForbiddenPlainDNS(cfg.DNS.DirectResolver) || isForbiddenPlainDNS(cfg.DNS.TunnelResolver) {
		return fmt.Errorf("%w: plain udp/tcp 1.1.1.1:53 resolver is forbidden", ErrInvalidConfig)
	}
	if cfg.TunAddress != "" {
		prefix, err := netip.ParsePrefix(cfg.TunAddress)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 24 || prefix.Bits() > 30 {
			return fmt.Errorf("%w: invalid tun_address %q", ErrInvalidConfig, cfg.TunAddress)
		}
	}
	if cfg.LanProxy != nil && cfg.LanProxy.Enabled {
		if cfg.LanProxy.Port < MinLANProxyPort || cfg.LanProxy.Port > MaxLANProxyPort {
			return fmt.Errorf("%w: lan_proxy port %d out of [%d,%d]", ErrInvalidConfig, cfg.LanProxy.Port, MinLANProxyPort, MaxLANProxyPort)
		}
	}
	return nil
}

func isForbiddenPlainDNS(resolver string) bool {
	r := strings.ToLower(strings.TrimSpace(resolver))
	switch r {
	case "1.1.1.1", "1.1.1.1:53", "udp://1.1.1.1", "udp://1.1.1.1:53", "tcp://1.1.1.1", "tcp://1.1.1.1:53":
		return true
	default:
		return false
	}
}
