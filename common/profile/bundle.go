package profile

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/engine"
)

const MaxBundleV3Bytes = 196 * 1024

var ErrBundle = errors.New("invalid or unsupported neutral profile")

var allowedFingerprints = map[string]bool{
	"chrome":  true,
	"firefox": true,
	"safari":  true,
	"ios":     true,
	"android": true,
	"edge":    true,
	"random":  true,
}

var allowedXHTTPModes = map[string]bool{
	"auto":       true,
	"packet-up":  true,
	"stream-up":  true,
	"stream-one": true,
}

var allowedShadowTLSSSMethods = map[string]bool{
	"aes-128-gcm":                   true,
	"aes-192-gcm":                   true,
	"aes-256-gcm":                   true,
	"chacha20-ietf-poly1305":        true,
	"xchacha20-ietf-poly1305":       true,
	"2022-blake3-aes-128-gcm":       true,
	"2022-blake3-aes-256-gcm":       true,
	"2022-blake3-chacha20-poly1305": true,
}

var allowedALPN = map[string]bool{
	"h3":       true,
	"h2":       true,
	"http/1.1": true,
}

var canonicalV3Protocols = map[engine.ProtocolKind]bool{
	engine.ProtocolVLESSRealityTCP:   true,
	engine.ProtocolVLESSRealityXHTTP: true,
	engine.ProtocolShadowTLSv3:       true,
	engine.ProtocolHysteria2:         true,
}

type Endpoint struct {
	ID        string     `json:"id"`
	Protocol  string     `json:"protocol"`
	Server    string     `json:"server"`
	Port      uint16     `json:"port"`
	Priority  int        `json:"priority,omitempty"`
	VLESS     VLESS      `json:"vless,omitzero"`
	TLS       Reality    `json:"tls,omitzero"`
	XHTTP     *XHTTP     `json:"xhttp,omitempty"`
	ShadowTLS *ShadowTLS `json:"shadowtls,omitempty"`
	Hysteria2 *Hysteria2 `json:"hysteria2,omitempty"`
	Host      *Host      `json:"host,omitempty"`
}

// Display metadata is signed with the paid endpoint, never inferred from its IP.
type Host struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country"`
	City    string `json:"city"`
}

func ValidID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func ValidLabel(value string, maximum int, empty bool) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > maximum || strings.TrimSpace(value) != value || (!empty && value == "") {
		return false
	}
	for _, c := range value {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

func (h Host) Validate() bool {
	return ValidID(h.ID) && ValidLabel(h.Name, 80, false) && ValidLabel(h.City, 80, true) &&
		(h.Country == "" || len(h.Country) == 2 && h.Country[0] >= 'A' && h.Country[0] <= 'Z' && h.Country[1] >= 'A' && h.Country[1] <= 'Z')
}

func (e Endpoint) HostInfo() Host {
	if e.Host != nil {
		return *e.Host
	}
	return Host{ID: e.ID, Name: e.ID}
}

type VLESS struct {
	UUID string `json:"uuid"`
	Flow string `json:"flow"`
}

type Reality struct {
	Mode        string `json:"mode"`
	ServerName  string `json:"server_name"`
	PublicKey   string `json:"public_key"`
	ShortID     string `json:"short_id"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type XHTTP struct {
	Path string `json:"path"`
	Host string `json:"host"`
	Mode string `json:"mode"`
}

type ShadowTLS struct {
	Version       int    `json:"version"`
	Password      string `json:"password"`
	ServerName    string `json:"server_name"`
	InnerProtocol string `json:"inner_protocol"`
	InnerPassword string `json:"inner_password"`
	InnerMethod   string `json:"inner_method"`
}

type Hysteria2 struct {
	Password     string   `json:"password"`
	ServerName   string   `json:"server_name"`
	ObfsType     string   `json:"obfs_type"`
	ObfsPassword string   `json:"obfs_password"`
	UpMbps       int      `json:"up_mbps"`
	DownMbps     int      `json:"down_mbps"`
	ALPN         []string `json:"alpn"`
}

type Bundle struct {
	V                int                   `json:"v"`
	RefreshAfter     int64                 `json:"refresh_after"`
	OfflineUntil     int64                 `json:"offline_until"`
	EntitlementUntil int64                 `json:"entitlement_until"`
	CascadePolicy    *engine.CascadePolicy `json:"cascade_policy,omitempty"`
	Endpoints        []Endpoint            `json:"endpoints"`
}

// EffectiveCascadePolicy returns the signed cascade policy for v3 bundles or
// a safe default policy for legacy v1/v2 bundles.
func (b Bundle) EffectiveCascadePolicy() engine.CascadePolicy {
	if b.CascadePolicy != nil {
		return *b.CascadePolicy
	}
	return engine.CascadePolicy{
		DefaultOrder: []engine.ProtocolKind{
			engine.ProtocolVLESSRealityTCP,
			engine.ProtocolVLESSRealityXHTTP,
			engine.ProtocolShadowTLSv3,
			engine.ProtocolHysteria2,
		},
		MobileOrder: []engine.ProtocolKind{
			engine.ProtocolVLESSRealityTCP,
			engine.ProtocolVLESSRealityXHTTP,
			engine.ProtocolShadowTLSv3,
			engine.ProtocolHysteria2,
		},
		WiFiOrder: []engine.ProtocolKind{
			engine.ProtocolVLESSRealityTCP,
			engine.ProtocolVLESSRealityXHTTP,
			engine.ProtocolShadowTLSv3,
			engine.ProtocolHysteria2,
		},
		FirstAttemptTimeoutMs: 5000,
		TotalBudgetMs:         20000,
		PreferTCPOnMobile:     true,
	}
}

func DecodeBundle(object envelope.Object) (Bundle, error) {
	raw := object.Data()
	if len(raw) == 0 || len(raw) > MaxBundleV3Bytes {
		return Bundle{}, ErrBundle
	}
	var b Bundle
	if envelope.DecodeStrict(raw, &b) != nil {
		return Bundle{}, ErrBundle
	}
	if b.V != 1 && b.V != 2 && b.V != 3 {
		return Bundle{}, ErrBundle
	}
	// Time invariants common across v1, v2, v3.
	if b.RefreshAfter < object.IssuedAt().Unix() ||
		b.RefreshAfter > object.ExpiresAt().Unix() ||
		b.OfflineUntil < object.ExpiresAt().Unix() ||
		b.OfflineUntil > b.EntitlementUntil ||
		b.EntitlementUntil <= object.IssuedAt().Unix() ||
		b.EntitlementUntil > 253402300799 {
		return Bundle{}, ErrBundle
	}

	rootMembers := []string{"v", "refresh_after", "offline_until", "entitlement_until", "endpoints"}
	maxEndpoints := 32
	if b.V == 3 {
		rootMembers = append(rootMembers, "cascade_policy")
		maxEndpoints = 128
	}
	if envelope.ExactMembers(raw, rootMembers...) != nil || len(b.Endpoints) < 1 || len(b.Endpoints) > maxEndpoints {
		return Bundle{}, ErrBundle
	}

	var topFields struct {
		CascadePolicy json.RawMessage   `json:"cascade_policy"`
		Endpoints     []json.RawMessage `json:"endpoints"`
	}
	_ = json.Unmarshal(raw, &topFields)

	if b.V == 3 {
		if b.CascadePolicy == nil || !validateCascadePolicy(topFields.CascadePolicy, *b.CascadePolicy) {
			return Bundle{}, ErrBundle
		}
	}

	seen := map[string]bool{}
	hosts := map[string]Host{}
	for i, e := range b.Endpoints {
		if !ValidID(e.ID) || seen[e.ID] {
			return Bundle{}, ErrBundle
		}
		seen[e.ID] = true
		var parts map[string]json.RawMessage
		_ = json.Unmarshal(topFields.Endpoints[i], &parts)

		if b.V == 1 || b.V == 2 {
			members := []string{"id", "protocol", "server", "port", "vless", "tls"}
			if b.V == 2 {
				members = append(members, "host")
			}
			if envelope.ExactMembers(topFields.Endpoints[i], members...) != nil {
				return Bundle{}, ErrBundle
			}
			if b.V == 2 {
				if !validateAndRecordHost(e.Host, parts["host"], hosts) {
					return Bundle{}, ErrBundle
				}
			}
			if envelope.ExactMembers(parts["vless"], "uuid", "flow") != nil ||
				envelope.ExactMembers(parts["tls"], "mode", "server_name", "public_key", "short_id") != nil {
				return Bundle{}, ErrBundle
			}
			if _, err := e.Compose(); err != nil {
				return Bundle{}, ErrBundle
			}
			continue
		}

		// v3 strict validation per docs/PROFILE_BUNDLE_V3.md §4.
		if e.Priority < 0 || e.Priority > 100 || !validPublicIPv4(e.Server) || e.Port == 0 {
			return Bundle{}, ErrBundle
		}
		if !validateAndRecordHost(e.Host, parts["host"], hosts) || len(hosts) > 32 {
			return Bundle{}, ErrBundle
		}
		switch engine.ProtocolKind(e.Protocol) {
		case engine.ProtocolVLESSRealityTCP:
			if envelope.ExactMembers(topFields.Endpoints[i], "id", "protocol", "server", "port", "priority", "host", "vless", "tls") != nil ||
				envelope.ExactMembers(parts["vless"], "uuid", "flow") != nil ||
				envelope.ExactMembers(parts["tls"], "mode", "server_name", "public_key", "short_id", "fingerprint") != nil {
				return Bundle{}, ErrBundle
			}
			if !validVLESS(e.VLESS, true) || !validRealityV3(e.TLS) {
				return Bundle{}, ErrBundle
			}
		case engine.ProtocolVLESSRealityXHTTP:
			if envelope.ExactMembers(topFields.Endpoints[i], "id", "protocol", "server", "port", "priority", "host", "vless", "tls", "xhttp") != nil ||
				envelope.ExactMembers(parts["vless"], "uuid", "flow") != nil ||
				envelope.ExactMembers(parts["tls"], "mode", "server_name", "public_key", "short_id", "fingerprint") != nil ||
				envelope.ExactMembers(parts["xhttp"], "path", "host", "mode") != nil ||
				e.XHTTP == nil {
				return Bundle{}, ErrBundle
			}
			if !validVLESS(e.VLESS, false) || !validRealityV3(e.TLS) || !validXHTTP(*e.XHTTP) {
				return Bundle{}, ErrBundle
			}
		case engine.ProtocolShadowTLSv3:
			if envelope.ExactMembers(topFields.Endpoints[i], "id", "protocol", "server", "port", "priority", "host", "shadowtls") != nil ||
				envelope.ExactMembers(parts["shadowtls"], "version", "password", "server_name", "inner_protocol", "inner_password", "inner_method") != nil ||
				e.ShadowTLS == nil {
				return Bundle{}, ErrBundle
			}
			if !validShadowTLS(*e.ShadowTLS) {
				return Bundle{}, ErrBundle
			}
		case engine.ProtocolHysteria2:
			if envelope.ExactMembers(topFields.Endpoints[i], "id", "protocol", "server", "port", "priority", "host", "hysteria2") != nil ||
				envelope.ExactMembers(parts["hysteria2"], "password", "server_name", "obfs_type", "obfs_password", "up_mbps", "down_mbps", "alpn") != nil ||
				e.Hysteria2 == nil {
				return Bundle{}, ErrBundle
			}
			if !validHysteria2(*e.Hysteria2) {
				return Bundle{}, ErrBundle
			}
		default:
			return Bundle{}, ErrBundle
		}
		if _, err := e.ToOutboundSpec(); err != nil {
			return Bundle{}, ErrBundle
		}
	}
	return b, nil
}

func validateAndRecordHost(h *Host, raw json.RawMessage, hosts map[string]Host) bool {
	if h == nil || !h.Validate() || envelope.ExactMembers(raw, "id", "name", "country", "city") != nil {
		return false
	}
	if old, ok := hosts[h.ID]; ok && old != *h {
		return false
	}
	hosts[h.ID] = *h
	return true
}

func validateCascadePolicy(raw json.RawMessage, p engine.CascadePolicy) bool {
	if envelope.ExactMembers(raw, "default_order", "mobile_order", "wifi_order", "first_attempt_timeout_ms", "total_budget_ms", "prefer_tcp_on_mobile") != nil {
		return false
	}
	if !validProtocolOrder(p.DefaultOrder) || !validProtocolOrder(p.MobileOrder) || !validProtocolOrder(p.WiFiOrder) {
		return false
	}
	if p.FirstAttemptTimeoutMs < 1000 || p.FirstAttemptTimeoutMs > 10000 ||
		p.TotalBudgetMs < 5000 || p.TotalBudgetMs > 30000 ||
		p.FirstAttemptTimeoutMs > p.TotalBudgetMs {
		return false
	}
	return true
}

func validProtocolOrder(order []engine.ProtocolKind) bool {
	if len(order) == 0 || len(order) > len(canonicalV3Protocols) {
		return false
	}
	seen := make(map[engine.ProtocolKind]bool, len(order))
	for _, p := range order {
		if !canonicalV3Protocols[p] || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

func validPublicIPv4(s string) bool {
	address, err := netip.ParseAddr(s)
	if err != nil || address.Zone() != "" || address.Is4In6() || !address.Is4() || !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4"} {
		if netip.MustParsePrefix(p).Contains(address) {
			return false
		}
	}
	return true
}

func validUUID(u string) bool {
	if len(u) != 36 || u[8] != '-' || u[13] != '-' || u[18] != '-' || u[23] != '-' {
		return false
	}
	compact := strings.ReplaceAll(u, "-", "")
	if len(compact) != 32 {
		return false
	}
	_, err := hex.DecodeString(compact)
	return err == nil
}

func validVLESS(v VLESS, allowVision bool) bool {
	if !validUUID(v.UUID) {
		return false
	}
	if allowVision {
		return v.Flow == "" || v.Flow == "xtls-rprx-vision"
	}
	return v.Flow == ""
}

func validRealityV3(r Reality) bool {
	if r.Mode != "reality" || !validHost(r.ServerName) || !allowedFingerprints[r.Fingerprint] {
		return false
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(r.PublicKey)
	if err != nil || len(publicKey) != 32 || len(r.PublicKey) != 43 {
		return false
	}
	if len(r.ShortID) > 16 || len(r.ShortID)%2 != 0 {
		return false
	}
	_, err = hex.DecodeString(r.ShortID)
	return err == nil
}

func validXHTTP(x XHTTP) bool {
	if len(x.Path) < 1 || len(x.Path) > 128 || x.Path[0] != '/' || !allowedXHTTPModes[x.Mode] {
		return false
	}
	for _, c := range x.Path {
		if unicode.IsSpace(c) || unicode.IsControl(c) {
			return false
		}
	}
	if x.Host != "" && !validHost(x.Host) {
		return false
	}
	return true
}

func validShadowTLS(s ShadowTLS) bool {
	if s.Version != 3 || len(s.Password) < 1 || len(s.Password) > 512 || !validHost(s.ServerName) ||
		len(s.InnerPassword) < 1 || len(s.InnerPassword) > 512 {
		return false
	}
	switch s.InnerProtocol {
	case "trojan":
		return s.InnerMethod == ""
	case "shadowsocks":
		return allowedShadowTLSSSMethods[s.InnerMethod]
	default:
		return false
	}
}

func validHysteria2(h Hysteria2) bool {
	if len(h.Password) < 1 || len(h.Password) > 512 || !validHost(h.ServerName) {
		return false
	}
	if h.UpMbps < 0 || h.UpMbps > 10000 || h.DownMbps < 0 || h.DownMbps > 10000 {
		return false
	}
	switch h.ObfsType {
	case "":
		if h.ObfsPassword != "" {
			return false
		}
	case "salamander":
		if len(h.ObfsPassword) < 1 || len(h.ObfsPassword) > 512 {
			return false
		}
	default:
		return false
	}
	for _, proto := range h.ALPN {
		if !allowedALPN[proto] {
			return false
		}
	}
	return true
}

// CanonicalProtocol normalizes v1/v2 "vless" to canonical "vless-reality-tcp"
// and preserves v3 canonical protocol names.
func (e Endpoint) CanonicalProtocol() engine.ProtocolKind {
	if e.Protocol == "vless" {
		return engine.ProtocolVLESSRealityTCP
	}
	return engine.ProtocolKind(e.Protocol)
}

// ToOutboundSpec converts any validated v1, v2, or v3 Endpoint into an engine-neutral OutboundSpec.
func (e Endpoint) ToOutboundSpec() (engine.OutboundSpec, error) {
	if !validPublicIPv4(e.Server) || e.Port == 0 {
		return engine.OutboundSpec{}, ErrBundle
	}
	proto := e.CanonicalProtocol()
	spec := engine.OutboundSpec{
		Tag:      "proxy",
		Protocol: proto,
		Server:   e.Server,
		Port:     e.Port,
	}
	switch proto {
	case engine.ProtocolVLESSRealityTCP:
		fp := e.TLS.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		if !validVLESS(e.VLESS, true) || !validRealityV3(Reality{
			Mode: e.TLS.Mode, ServerName: e.TLS.ServerName, PublicKey: e.TLS.PublicKey, ShortID: e.TLS.ShortID, Fingerprint: fp,
		}) {
			return engine.OutboundSpec{}, ErrBundle
		}
		spec.VLESS = &engine.VLESSSpec{UUID: e.VLESS.UUID, Flow: e.VLESS.Flow}
		spec.TLS = &engine.TLSSpec{
			Enabled:     true,
			ServerName:  e.TLS.ServerName,
			Fingerprint: fp,
			Reality: &engine.RealitySpec{
				PublicKey: e.TLS.PublicKey,
				ShortID:   e.TLS.ShortID,
			},
		}
	case engine.ProtocolVLESSRealityXHTTP:
		if e.XHTTP == nil || !validVLESS(e.VLESS, false) || !validRealityV3(e.TLS) || !validXHTTP(*e.XHTTP) {
			return engine.OutboundSpec{}, ErrBundle
		}
		spec.VLESS = &engine.VLESSSpec{UUID: e.VLESS.UUID, Flow: ""}
		spec.TLS = &engine.TLSSpec{
			Enabled:     true,
			ServerName:  e.TLS.ServerName,
			Fingerprint: e.TLS.Fingerprint,
			Reality: &engine.RealitySpec{
				PublicKey: e.TLS.PublicKey,
				ShortID:   e.TLS.ShortID,
			},
		}
		spec.Transport = &engine.TransportSpec{
			Type: engine.TransportXHTTP,
			Path: e.XHTTP.Path,
			Host: e.XHTTP.Host,
			Mode: e.XHTTP.Mode,
		}
	case engine.ProtocolShadowTLSv3:
		if e.ShadowTLS == nil || !validShadowTLS(*e.ShadowTLS) {
			return engine.OutboundSpec{}, ErrBundle
		}
		spec.ShadowTLS = &engine.ShadowTLSSpec{
			Version:       e.ShadowTLS.Version,
			Password:      e.ShadowTLS.Password,
			ServerName:    e.ShadowTLS.ServerName,
			InnerProtocol: e.ShadowTLS.InnerProtocol,
			InnerPassword: e.ShadowTLS.InnerPassword,
			InnerMethod:   e.ShadowTLS.InnerMethod,
		}
	case engine.ProtocolHysteria2:
		if e.Hysteria2 == nil || !validHysteria2(*e.Hysteria2) {
			return engine.OutboundSpec{}, ErrBundle
		}
		alpn := append([]string(nil), e.Hysteria2.ALPN...)
		spec.Hysteria2 = &engine.Hysteria2Spec{
			Password:     e.Hysteria2.Password,
			ServerName:   e.Hysteria2.ServerName,
			ObfsType:     e.Hysteria2.ObfsType,
			ObfsPassword: e.Hysteria2.ObfsPassword,
			UpMbps:       e.Hysteria2.UpMbps,
			DownMbps:     e.Hysteria2.DownMbps,
			ALPN:         alpn,
		}
	default:
		return engine.OutboundSpec{}, ErrBundle
	}
	return spec, nil
}

// ToNeutralConfig builds a validated engine.NeutralConfig for this endpoint.
// FakeIP (198.18.0.0/15) and non-UDP-53 direct DNS are always enforced.
func (e Endpoint) ToNeutralConfig(profileID, tunAddr string, routingCfg engine.RoutingConfig, mtu int, allowLAN, strict bool) (engine.NeutralConfig, error) {
	outbound, err := e.ToOutboundSpec()
	if err != nil {
		return engine.NeutralConfig{}, err
	}
	if mtu == 0 {
		mtu = engine.DefaultMTU
	}
	if tunAddr == "" {
		tunAddr = "100.65.1.1/30"
	}
	cfg := engine.NeutralConfig{
		ProfileKind: "account",
		ProfileID:   profileID,
		Outbound:    outbound,
		DNS: engine.DNSSpec{
			FakeIPEnabled:  true,
			FakeIPv4Range:  engine.DefaultFakeIPv4Range,
			DirectResolver: "local",
			TunnelResolver: "https://1.1.1.1/dns-query",
		},
		Routing:    routingCfg,
		MTU:        mtu,
		AllowLAN:   allowLAN,
		StrictMode: strict,
		TunAddress: tunAddr,
	}
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return engine.NeutralConfig{}, err
	}
	return cfg, nil
}

// Compose composes a TUN-only configuration for any v1/v2/v3 endpoint.
// If an engine is registered in this build, v3 multi-protocol endpoints use it;
// v1/v2 VLESS Reality TCP retains legacy ComposeLab behavior for backward compatibility.
func (e Endpoint) Compose() (string, error) {
	proto := e.CanonicalProtocol()
	if (e.Protocol == "vless" || proto == engine.ProtocolVLESSRealityTCP) && e.XHTTP == nil && e.ShadowTLS == nil && e.Hysteria2 == nil {
		if e.TLS.Mode != "reality" || !validPublicIPv4(e.Server) {
			return "", ErrBundle
		}
		raw, _ := json.Marshal(LabProfile{e.Server, e.Port, e.VLESS.UUID, e.TLS.ServerName, e.TLS.PublicKey, e.TLS.ShortID, &e.VLESS.Flow})
		return ComposeLab(raw)
	}
	cfg, err := e.ToNeutralConfig(e.ID, "", engine.RoutingConfig{RejectIPv6: true}, engine.DefaultMTU, false, false)
	if err != nil {
		return "", ErrBundle
	}
	if eng, engErr := engine.Default(); engErr == nil {
		raw, composeErr := eng.ComposeConfig(cfg)
		if composeErr != nil {
			return "", composeErr
		}
		return string(raw), nil
	}
	// Pure neutral JSON fallback when no concrete engine is registered (e.g. unit tests without engine build tags).
	raw, err := json.Marshal(cfg)
	return string(raw), err
}

func (b Bundle) Compose(id string, now time.Time) (string, string, error) {
	if now.IsZero() || now.Unix() >= b.OfflineUntil || now.Unix() >= b.EntitlementUntil {
		return "", "", envelope.ErrTime
	}
	for _, e := range b.Endpoints {
		if e.ID == id {
			config, err := e.Compose()
			return config, e.Server, err
		}
	}
	return "", "", ErrBundle
}
