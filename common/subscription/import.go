package subscription

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/routing"
	"netode.local/netcore/engine"
)

const maxImportedEndpoints = 256

var ErrImport = errors.New("SUBSCRIPTION_FORMAT_UNSUPPORTED")

type ImportedProfile struct {
	Endpoints      []ImportedEndpoint `json:"endpoints"`
	Skipped        int                `json:"skipped"`
	SkippedReasons map[string]int     `json:"skipped_reasons"`
	Truncated      bool               `json:"truncated"`
	SourceKind     string             `json:"source_kind"`
}

type ImportedEndpoint struct {
	Name      string              `json:"name"`
	Protocol  string              `json:"protocol"`
	Transport string              `json:"transport"`
	TLSMode   string              `json:"tls_mode"` // "none" | "tls" | "reality"
	Country   string              `json:"country"`
	FlagCC    string              `json:"flag_cc"`
	Spec      engine.OutboundSpec `json:"spec"`
	Outbound  map[string]any      `json:"outbound"`
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var hostnamePattern = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var shortIDPattern = regexp.MustCompile(`^(?:[0-9a-fA-F]{2}){0,8}$`)

var ssMethods = map[string]bool{
	"aes-128-gcm": true, "aes-192-gcm": true, "aes-256-gcm": true,
	"chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true, "2022-blake3-chacha20-poly1305": true,
}

var allowedUTLSFingerprints = map[string]bool{
	"chrome":  true,
	"firefox": true,
	"safari":  true,
	"ios":     true,
	"android": true,
	"edge":    true,
	"random":  true,
}

var allowedALPNValues = map[string]bool{
	"h3":       true,
	"h2":       true,
	"http/1.1": true,
}

var allowedXHTTPModes = map[string]bool{
	"":           true,
	"auto":       true,
	"packet-up":  true,
	"stream-up":  true,
	"stream-one": true,
}

var allowedPacketEncodings = map[string]bool{
	"":           true,
	"packetaddr": true,
	"xudp":       true,
}

// ParseImport projects supported endpoint fields into sanitized neutral specs.
// Source DNS, routes, plugins, dialer options and listeners cannot reach the output.
// Subscriptions containing > 256 servers are truncated cleanly with Truncated=true.
func ParseImport(raw []byte) (ImportedProfile, error) {
	if len(raw) == 0 || len(raw) > fetch.MaxSubscriptionBytes {
		return ImportedProfile{}, ErrImport
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	if len(raw) == 0 || !utf8.Valid(raw) {
		return ImportedProfile{}, ErrImport
	}
	var sources []map[string]any
	truncated := false
	sourceKind := "uri"
	switch {
	case raw[0] == '{':
		sourceKind = "singbox"
		var top map[string]json.RawMessage
		if envelope.DecodeStrict(raw, &top) != nil {
			return ImportedProfile{}, ErrImport
		}
		var outbounds []map[string]any
		var endpoints []map[string]any
		hasOutbounds := false
		if obRaw, ok := top["outbounds"]; ok && len(obRaw) > 0 {
			if json.Unmarshal(obRaw, &outbounds) != nil {
				return ImportedProfile{}, ErrImport
			}
			hasOutbounds = true
			sources = append(sources, outbounds...)
		}
		if epRaw, ok := top["endpoints"]; ok && len(epRaw) > 0 {
			if json.Unmarshal(epRaw, &endpoints) != nil {
				return ImportedProfile{}, ErrImport
			}
			hasOutbounds = true
			sources = append(sources, endpoints...)
		}
		if !hasOutbounds {
			return ImportedProfile{}, ErrImport
		}
	case bytes.Contains(raw, []byte("proxies:")):
		sourceKind = "clash"
		var err error
		sources, truncated, err = parseClash(raw)
		if err != nil {
			return ImportedProfile{}, err
		}
	default:
		lines := subscriptionLines(raw)
		if len(lines) > maxImportedEndpoints {
			lines = lines[:maxImportedEndpoints]
			truncated = true
		}
		for _, line := range lines {
			sources = append(sources, endpointFromURI(line))
		}
	}
	if len(sources) < 1 {
		return ImportedProfile{}, ErrImport
	}
	if len(sources) > maxImportedEndpoints {
		sources = sources[:maxImportedEndpoints]
		truncated = true
	}

	result := ImportedProfile{
		SkippedReasons: make(map[string]int),
		Truncated:      truncated,
		SourceKind:     sourceKind,
	}
	for _, source := range sources {
		if source == nil {
			result.Skipped++
			result.SkippedReasons["malformed_entry"]++
			continue
		}
		if reason, hasReason := source["_skip_reason"].(string); hasReason && reason != "" {
			result.Skipped++
			result.SkippedReasons[reason]++
			continue
		}
		entry, reason := sanitizeEndpoint(source)
		if reason != "" {
			result.Skipped++
			result.SkippedReasons[reason]++
			continue
		}
		result.Endpoints = append(result.Endpoints, entry)
	}
	if len(result.Endpoints) == 0 {
		return result, ErrImport
	}
	return result, nil
}

func subscriptionLines(raw []byte) []string {
	if !bytes.Contains(raw, []byte("://")) {
		if decoded := decodeBase64(strings.Join(strings.Fields(string(raw)), "")); len(decoded) > 0 && utf8.Valid(decoded) {
			raw = decoded
		}
	}
	return strings.Fields(string(raw))
}

func decodeBase64(raw string) []byte {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if value, err := enc.DecodeString(raw); err == nil {
			return value
		}
	}
	return nil
}

// ImportOutbound parses the stored payload again at the engine boundary.
// Indexes are scoped to the stored payload and never interpreted as a URL.
func ImportOutbound(raw []byte, index int) (map[string]any, error) {
	result, err := ParseImport(raw)
	if err != nil || index < 0 || index >= len(result.Endpoints) {
		return nil, ErrImport
	}
	return result.Endpoints[index].Outbound, nil
}

// ImportOutboundSpec returns the engine-neutral OutboundSpec for the selected classic server.
func ImportOutboundSpec(raw []byte, index int) (engine.OutboundSpec, error) {
	result, err := ParseImport(raw)
	if err != nil || index < 0 || index >= len(result.Endpoints) {
		return engine.OutboundSpec{}, ErrImport
	}
	return result.Endpoints[index].Spec, nil
}

// ImportNeutralConfig builds a validated engine.NeutralConfig for a classic server,
// with embedded RU direct preset, randomized RFC 6598 /30 TUN address,
// mandatory FakeIP (198.18.0.0/15), and system/local bootstrap DNS (never udp 1.1.1.1).
func ImportNeutralConfig(raw []byte, index int, tunAddr string) (engine.NeutralConfig, error) {
	result, err := ParseImport(raw)
	if err != nil || index < 0 || index >= len(result.Endpoints) {
		return engine.NeutralConfig{}, ErrImport
	}
	ep := result.Endpoints[index]
	if tunAddr == "" {
		tunAddr = routing.RandomTunAddress(nil)
	}
	cfg := engine.NeutralConfig{
		ProfileKind: "classic",
		ProfileID:   ep.Name,
		Outbound:    ep.Spec,
		DNS:         routing.DefaultNeutralDNS(),
		Routing:     routing.DefaultRussianDirectRouting(),
		MTU:         engine.DefaultMTU,
		AllowLAN:    false,
		StrictMode:  false,
		TunAddress:  tunAddr,
	}
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return engine.NeutralConfig{}, err
	}
	return cfg, nil
}

// ComposeImport composes a TUN-only configuration for the selected classic server
// through the unified NeutralConfig pipeline (FakeIP 198.18.0.0/15, local bootstrap DNS,
// embedded RU direct preset, randomized RFC 6598 /30 TUN address, zero open listeners).
func ComposeImport(raw []byte, index int) (string, error) {
	result, err := ParseImport(raw)
	if err != nil || index < 0 || index >= len(result.Endpoints) {
		return "", ErrImport
	}
	ep := result.Endpoints[index]
	tunAddr := routing.RandomTunAddress(nil)
	cfg := engine.NeutralConfig{
		ProfileKind: "classic",
		ProfileID:   ep.Name,
		Outbound:    ep.Spec,
		DNS:         routing.DefaultNeutralDNS(),
		Routing:     routing.DefaultRussianDirectRouting(),
		MTU:         engine.DefaultMTU,
		AllowLAN:    false,
		StrictMode:  false,
		TunAddress:  tunAddr,
	}
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return "", err
	}
	// If a concrete engine is compiled into this binary (engine_singbox or engine_xray),
	// delegate config composition to it for supported protocols.
	if eng, engErr := engine.Default(); engErr == nil && eng.Caps().SupportsProtocol(ep.Spec.Protocol) {
		composed, composeErr := eng.ComposeConfig(cfg)
		if composeErr != nil {
			return "", composeErr
		}
		return string(composed), nil
	}
	return composeFallbackSingBox(ep, cfg)
}

func composeFallbackSingBox(ep ImportedEndpoint, cfg engine.NeutralConfig) (string, error) {
	directSuffixes := cfg.Routing.DirectDomainSuffixes
	if len(directSuffixes) == 0 && cfg.Routing.RussianDirectEnabled {
		directSuffixes = routing.EmbeddedRussianDirectSuffixes()
	}

	dnsServers := []any{
		map[string]any{"type": "local", "tag": "bootstrap-dns"},
		map[string]any{
			"type": "https", "tag": "netode-dns-vpn", "server": "1.1.1.1", "path": "/dns-query",
			"detour": "proxy", "tls": map[string]any{"enabled": true, "server_name": "cloudflare-dns.com"},
		},
		map[string]any{"type": "fakeip", "tag": "netode-dns-fakeip", "inet4_range": engine.DefaultFakeIPv4Range},
	}
	dnsRules := []any{}
	if !cfg.StrictMode && len(directSuffixes) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"domain_suffix": directSuffixes,
			"action":        "route",
			"server":        "bootstrap-dns",
		})
	}
	dnsRules = append(dnsRules,
		map[string]any{"query_type": []string{"A"}, "action": "route", "server": "netode-dns-fakeip", "rewrite_ttl": 60},
		map[string]any{"query_type": []string{"AAAA", "HTTPS", "SVCB", "ANY"}, "action": "predefined", "rcode": "NOERROR"},
	)

	routeRules := []any{
		map[string]any{"ip_version": 6, "action": "reject"},
		map[string]any{"ip_cidr": []string{engine.DefaultFakeIPv4Range}, "action": "reject"},
		map[string]any{"port": []int{53}, "action": "hijack-dns"},
		map[string]any{"port": []int{853}, "action": "route", "outbound": "proxy"},
	}
	if !cfg.StrictMode && len(directSuffixes) > 0 {
		routeRules = append(routeRules, map[string]any{
			"domain_suffix": directSuffixes,
			"action":        "route",
			"outbound":      "direct",
		})
	}

	top := map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{
			"servers":         dnsServers,
			"rules":           dnsRules,
			"final":           "netode-dns-vpn",
			"reverse_mapping": false,
		},
		"inbounds": []any{map[string]any{
			"type": "tun", "tag": "tun-in", "address": []string{cfg.TunAddress},
			"mtu": cfg.MTU, "auto_route": true, "strict_route": true, "stack": "gvisor",
		}},
		"route": map[string]any{
			"rules":                   routeRules,
			"final":                   "proxy",
			"auto_detect_interface":   true,
			"default_domain_resolver": "bootstrap-dns",
		},
	}

	outbounds := []any{}
	if ep.Protocol == string(engine.ProtocolWireGuard) && ep.Spec.WireGuard != nil {
		wg := ep.Spec.WireGuard
		peer := map[string]any{
			"address":     ep.Spec.Server,
			"port":        ep.Spec.Port,
			"public_key":  wg.PeerPublicKey,
			"allowed_ips": []string{"0.0.0.0/0"},
		}
		if wg.PreSharedKey != "" {
			peer["pre_shared_key"] = wg.PreSharedKey
		}
		if len(wg.Reserved) > 0 {
			res := make([]int, len(wg.Reserved))
			for i, b := range wg.Reserved {
				res[i] = int(b)
			}
			peer["reserved"] = res
		}
		wgEp := map[string]any{
			"type":        "wireguard",
			"tag":         "proxy",
			"address":     wg.LocalAddress,
			"private_key": wg.PrivateKey,
			"peers":       []any{peer},
		}
		if wg.MTU > 0 {
			wgEp["mtu"] = wg.MTU
		}
		top["endpoints"] = []any{wgEp}
	} else if ep.Protocol == string(engine.ProtocolShadowTLSv3) && ep.Spec.ShadowTLS != nil {
		st := ep.Spec.ShadowTLS
		inner := map[string]any{
			"type":   st.InnerProtocol,
			"tag":    "proxy",
			"detour": "shadowtls-out",
		}
		if st.InnerProtocol == "trojan" {
			inner["password"] = st.InnerPassword
		} else {
			inner["method"] = st.InnerMethod
			inner["password"] = st.InnerPassword
		}
		outer := map[string]any{
			"type":        "shadowtls",
			"tag":         "shadowtls-out",
			"server":      ep.Spec.Server,
			"server_port": ep.Spec.Port,
			"version":     3,
			"password":    st.Password,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": st.ServerName,
				"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
			},
		}
		outbounds = append(outbounds, inner, outer)
	} else {
		outbounds = append(outbounds, ep.Outbound)
	}
	if !cfg.StrictMode && len(directSuffixes) > 0 {
		outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})
	}
	top["outbounds"] = outbounds

	encoded, err := json.Marshal(top)
	return string(encoded), err
}

func stringValue(values map[string]any, key string) string {
	value, _ := values[key].(string)
	return value
}

func intValue(value any) (int, bool) {
	switch n := value.(type) {
	case float64:
		if float64(int(n)) == n {
			return int(n), true
		}
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint16:
		return int(n), true
	case string:
		if n == "" {
			return 0, false
		}
		v, err := strconv.Atoi(strings.TrimSpace(n))
		if err == nil {
			return v, true
		}
	}
	return 0, false
}

func portValue(value any) uint16 {
	switch n := value.(type) {
	case float64:
		if n >= 1 && n <= 65535 && float64(uint16(n)) == n {
			return uint16(n)
		}
	case int:
		if n >= 1 && n <= 65535 {
			return uint16(n)
		}
	case uint16:
		return n
	case string:
		port, _ := strconv.ParseUint(strings.TrimSpace(n), 10, 16)
		return uint16(port)
	}
	return 0
}

func serverValid(server string) bool {
	if ip, err := netip.ParseAddr(server); err == nil {
		return fetch.PublicIP(ip.String())
	}
	host := strings.ToLower(server)
	for _, suffix := range []string{".local", ".localhost", ".internal", ".lan", ".home", ".onion"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return len(host) <= 253 && hostnamePattern.MatchString(host)
}

func validSafePath(p string) bool {
	if len(p) > 256 {
		return false
	}
	if p != "" && p[0] != '/' {
		return false
	}
	for _, c := range p {
		if unicode.IsControl(c) || unicode.IsSpace(c) {
			return false
		}
	}
	return true
}

func sanitizeTransport(raw any, kind string) (map[string]any, *engine.TransportSpec, string) {
	if raw == nil {
		return nil, nil, ""
	}
	in, ok := raw.(map[string]any)
	if !ok {
		return nil, nil, "unsupported_transport"
	}
	tType := strings.ToLower(strings.TrimSpace(stringValue(in, "type")))
	if tType == "" || tType == "tcp" || tType == "raw" {
		return nil, nil, ""
	}
	if kind != "vless" && kind != "vmess" && kind != "trojan" {
		return nil, nil, "unsupported_transport"
	}
	switch tType {
	case "ws", "websocket":
		path := stringValue(in, "path")
		if path == "" {
			path = "/"
		}
		if !validSafePath(path) {
			return nil, nil, "unsupported_transport"
		}
		host := stringValue(in, "host")
		if host == "" {
			if headers, ok := in["headers"].(map[string]any); ok {
				host = stringValue(headers, "Host")
				if host == "" {
					host = stringValue(headers, "host")
				}
			}
		}
		if host != "" && !serverValid(host) {
			return nil, nil, "unsupported_transport"
		}
		ed := 0
		if v, ok := intValue(in["max_early_data"]); ok && v > 0 && v <= 65536 {
			ed = v
		} else if v, ok := intValue(in["early_data"]); ok && v > 0 && v <= 65536 {
			ed = v
		}
		out := map[string]any{"type": "ws", "path": path}
		if host != "" {
			out["headers"] = map[string]any{"Host": host}
		}
		if ed > 0 {
			out["max_early_data"] = ed
			out["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		return out, &engine.TransportSpec{Type: engine.TransportWS, Path: path, Host: host, EarlyData: ed}, ""

	case "grpc":
		sn := stringValue(in, "service_name")
		if sn == "" {
			sn = stringValue(in, "serviceName")
		}
		if len(sn) > 128 || strings.ContainsAny(sn, " \t\r\n") {
			return nil, nil, "unsupported_transport"
		}
		out := map[string]any{"type": "grpc"}
		if sn != "" {
			out["service_name"] = sn
		}
		return out, &engine.TransportSpec{Type: engine.TransportGRPC, ServiceName: sn}, ""

	case "httpupgrade":
		path := stringValue(in, "path")
		if path == "" {
			path = "/"
		}
		if !validSafePath(path) {
			return nil, nil, "unsupported_transport"
		}
		host := stringValue(in, "host")
		if host != "" && !serverValid(host) {
			return nil, nil, "unsupported_transport"
		}
		out := map[string]any{"type": "httpupgrade", "path": path}
		if host != "" {
			out["host"] = host
		}
		return out, &engine.TransportSpec{Type: engine.TransportHTTPUpgrade, Path: path, Host: host}, ""

	case "xhttp", "splithttp":
		path := stringValue(in, "path")
		if path == "" {
			path = "/"
		}
		if !validSafePath(path) {
			return nil, nil, "unsupported_transport"
		}
		host := stringValue(in, "host")
		if host != "" && !serverValid(host) {
			return nil, nil, "unsupported_transport"
		}
		mode := strings.ToLower(strings.TrimSpace(stringValue(in, "mode")))
		if !allowedXHTTPModes[mode] {
			return nil, nil, "unsupported_transport"
		}
		if mode == "" {
			mode = "auto"
		}
		out := map[string]any{"type": "http", "path": path}
		if host != "" {
			out["host"] = []string{host}
		}
		return out, &engine.TransportSpec{Type: engine.TransportXHTTP, Path: path, Host: host, Mode: mode}, ""

	case "http", "h2":
		path := stringValue(in, "path")
		if path == "" {
			path = "/"
		}
		if !validSafePath(path) {
			return nil, nil, "unsupported_transport"
		}
		host := ""
		switch h := in["host"].(type) {
		case string:
			host = h
		case []any:
			if len(h) > 0 {
				host, _ = h[0].(string)
			}
		case []string:
			if len(h) > 0 {
				host = h[0]
			}
		}
		if host != "" && !serverValid(host) {
			return nil, nil, "unsupported_transport"
		}
		out := map[string]any{"type": "http", "path": path}
		if host != "" {
			out["host"] = []string{host}
		}
		return out, &engine.TransportSpec{Type: engine.TransportH2, Path: path, Host: host}, ""

	default:
		return nil, nil, "unsupported_transport"
	}
}

func sanitizeEndpoint(in map[string]any) (ImportedEndpoint, string) {
	kind := strings.ToLower(strings.TrimSpace(stringValue(in, "type")))
	if kind == "hy2" {
		kind = "hysteria2"
	}
	if kind == "ss" {
		kind = "shadowsocks"
	}
	if in["detour"] != nil {
		return ImportedEndpoint{}, "detour_rejected"
	}
	if in["plugin"] != nil {
		return ImportedEndpoint{}, "plugin_rejected"
	}

	// WireGuard uses peers/address in sing-box JSON or server/port in URI/Clash.
	if kind == "wireguard" {
		return sanitizeWireGuard(in)
	}
	if kind == "shadowtls" {
		return sanitizeShadowTLS(in)
	}

	server, port := stringValue(in, "server"), portValue(in["server_port"])
	if !serverValid(server) {
		return ImportedEndpoint{}, "invalid_server"
	}
	if port == 0 {
		return ImportedEndpoint{}, "invalid_port"
	}

	out := map[string]any{"type": kind, "tag": "proxy", "server": server, "server_port": port}
	name := strings.TrimSpace(stringValue(in, "tag"))
	if !profile.ValidLabel(name, 80, false) {
		name = server
	}
	cc, country := inferCountryFromTag(name)

	transportMap, transportSpec, tReason := sanitizeTransport(in["transport"], kind)
	if tReason != "" {
		return ImportedEndpoint{}, tReason
	}
	if transportMap != nil {
		out["transport"] = transportMap
	}

	spec := engine.OutboundSpec{
		Tag:       "proxy",
		Server:    server,
		Port:      port,
		Transport: transportSpec,
	}

	switch kind {
	case "vless", "vmess", "tuic":
		uuid := stringValue(in, "uuid")
		if !uuidPattern.MatchString(uuid) {
			return ImportedEndpoint{}, "invalid_credentials"
		}
		out["uuid"] = uuid
	}

	switch kind {
	case "vless":
		flow := stringValue(in, "flow")
		if flow != "" && flow != "xtls-rprx-vision" {
			return ImportedEndpoint{}, "invalid_credentials"
		}
		if transportSpec != nil && flow != "" {
			return ImportedEndpoint{}, "unsupported_transport"
		}
		pktEnc := strings.ToLower(strings.TrimSpace(stringValue(in, "packet_encoding")))
		if !allowedPacketEncodings[pktEnc] {
			return ImportedEndpoint{}, "invalid_credentials"
		}
		out["flow"] = flow
		if pktEnc != "" {
			out["packet_encoding"] = pktEnc
		}
		spec.Protocol = engine.ProtocolVLESS
		spec.VLESS = &engine.VLESSSpec{UUID: out["uuid"].(string), Flow: flow, PacketEncoding: pktEnc}

	case "vmess":
		security := stringValue(in, "security")
		switch security {
		case "", "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero":
		default:
			return ImportedEndpoint{}, "invalid_credentials"
		}
		if aid := in["alter_id"]; aid != nil && aid != 0 && aid != float64(0) && aid != "0" {
			return ImportedEndpoint{}, "invalid_credentials"
		}
		if security == "" {
			security = "auto"
		}
		out["security"] = security
		spec.Protocol = engine.ProtocolVMess
		spec.VMess = &engine.VMessSpec{UUID: out["uuid"].(string), Security: security}

	case "shadowsocks", "trojan", "hysteria2", "anytls", "tuic":
		password := stringValue(in, "password")
		if password == "" || len(password) > 512 {
			return ImportedEndpoint{}, "invalid_credentials"
		}
		out["password"] = password
		switch kind {
		case "shadowsocks":
			method := stringValue(in, "method")
			if !ssMethods[method] {
				return ImportedEndpoint{}, "invalid_credentials"
			}
			out["method"] = method
			spec.Protocol = engine.ProtocolShadowsocks
			spec.Shadowsocks = &engine.ShadowsocksSpec{Method: method, Password: password}
		case "trojan":
			spec.Protocol = engine.ProtocolTrojan
			spec.Trojan = &engine.TrojanSpec{Password: password}
		case "anytls":
			spec.Protocol = engine.ProtocolAnyTLS
			spec.AnyTLS = &engine.AnyTLSSpec{Password: password}
		case "hysteria2":
			spec.Protocol = engine.ProtocolHysteria2
			hy := &engine.Hysteria2Spec{Password: password, ServerName: server}
			if in["obfs"] != nil {
				obfs, ok := in["obfs"].(map[string]any)
				obfsPwd := stringValue(obfs, "password")
				if !ok || stringValue(obfs, "type") != "salamander" || len(obfsPwd) == 0 || len(obfsPwd) > 512 {
					return ImportedEndpoint{}, "invalid_credentials"
				}
				out["obfs"] = map[string]any{"type": "salamander", "password": obfsPwd}
				hy.ObfsType = "salamander"
				hy.ObfsPassword = obfsPwd
			}
			if up, ok := intValue(in["up_mbps"]); ok && up > 0 && up <= 10000 {
				out["up_mbps"] = up
				hy.UpMbps = up
			}
			if down, ok := intValue(in["down_mbps"]); ok && down > 0 && down <= 10000 {
				out["down_mbps"] = down
				hy.DownMbps = down
			}
			spec.Hysteria2 = hy
		case "tuic":
			spec.Protocol = engine.ProtocolKind("tuic")
		}
	default:
		return ImportedEndpoint{}, "unsupported_protocol"
	}

	tlsMap, tlsSpec, tlsReason := sanitizeTLS(in["tls"], kind)
	if tlsReason != "" {
		return ImportedEndpoint{}, tlsReason
	}
	if tlsMap != nil {
		out["tls"] = tlsMap
		spec.TLS = tlsSpec
		if spec.Hysteria2 != nil {
			if tlsSpec.ServerName != "" {
				spec.Hysteria2.ServerName = tlsSpec.ServerName
			}
			if len(tlsSpec.ALPN) > 0 {
				spec.Hysteria2.ALPN = append([]string(nil), tlsSpec.ALPN...)
			}
		}
	}
	if (kind == "trojan" || kind == "hysteria2" || kind == "anytls" || kind == "tuic" || out["flow"] == "xtls-rprx-vision") && tlsMap == nil {
		return ImportedEndpoint{}, "tls_required"
	}

	// Refine canonical protocol for VLESS Reality TCP / XHTTP.
	if kind == "vless" && tlsSpec != nil && tlsSpec.Reality != nil {
		if transportSpec == nil {
			spec.Protocol = engine.ProtocolVLESSRealityTCP
		} else if transportSpec.Type == engine.TransportXHTTP {
			spec.Protocol = engine.ProtocolVLESSRealityXHTTP
		}
	}

	tlsMode := "none"
	if tlsSpec != nil && tlsSpec.Enabled {
		if tlsSpec.Reality != nil {
			tlsMode = "reality"
		} else {
			tlsMode = "tls"
		}
	}
	transportName := "tcp"
	if kind == "hysteria2" || kind == "tuic" {
		transportName = "udp"
	} else if transportSpec != nil {
		transportName = string(transportSpec.Type)
	}

	return ImportedEndpoint{
		Name:      name,
		Protocol:  string(spec.Protocol),
		Transport: transportName,
		TLSMode:   tlsMode,
		Country:   country,
		FlagCC:    cc,
		Spec:      spec,
		Outbound:  out,
	}, ""
}

func sanitizeShadowTLS(in map[string]any) (ImportedEndpoint, string) {
	server, port := stringValue(in, "server"), portValue(in["server_port"])
	if !serverValid(server) {
		return ImportedEndpoint{}, "invalid_server"
	}
	if port == 0 {
		return ImportedEndpoint{}, "invalid_port"
	}
	ver, _ := intValue(in["version"])
	if ver != 3 {
		return ImportedEndpoint{}, "unsupported_protocol"
	}
	pwd := stringValue(in, "password")
	sni := stringValue(in, "server_name")
	if sni == "" {
		if tlsMap, ok := in["tls"].(map[string]any); ok {
			sni = stringValue(tlsMap, "server_name")
		}
	}
	innerProto := strings.ToLower(strings.TrimSpace(stringValue(in, "inner_protocol")))
	innerPwd := stringValue(in, "inner_password")
	innerMethod := stringValue(in, "inner_method")
	if innerProto == "" {
		innerProto = "trojan"
	}
	if len(pwd) < 1 || len(pwd) > 512 || !serverValid(sni) || len(innerPwd) < 1 || len(innerPwd) > 512 {
		return ImportedEndpoint{}, "invalid_credentials"
	}
	if innerProto == "shadowsocks" {
		if !ssMethods[innerMethod] {
			return ImportedEndpoint{}, "invalid_credentials"
		}
	} else if innerProto == "trojan" {
		innerMethod = ""
	} else {
		return ImportedEndpoint{}, "unsupported_protocol"
	}

	name := strings.TrimSpace(stringValue(in, "tag"))
	if !profile.ValidLabel(name, 80, false) {
		name = server
	}
	cc, country := inferCountryFromTag(name)
	spec := engine.OutboundSpec{
		Tag:      "proxy",
		Protocol: engine.ProtocolShadowTLSv3,
		Server:   server,
		Port:     port,
		ShadowTLS: &engine.ShadowTLSSpec{
			Version:       3,
			Password:      pwd,
			ServerName:    sni,
			InnerProtocol: innerProto,
			InnerPassword: innerPwd,
			InnerMethod:   innerMethod,
		},
	}
	out := map[string]any{
		"type":           "shadowtls",
		"tag":            "proxy",
		"server":         server,
		"server_port":    port,
		"version":        3,
		"password":       pwd,
		"server_name":    sni,
		"inner_protocol": innerProto,
		"inner_password": innerPwd,
		"inner_method":   innerMethod,
	}
	return ImportedEndpoint{
		Name:      name,
		Protocol:  string(engine.ProtocolShadowTLSv3),
		Transport: "tcp",
		TLSMode:   "tls",
		Country:   country,
		FlagCC:    cc,
		Spec:      spec,
		Outbound:  out,
	}, ""
}

func sanitizeWireGuard(in map[string]any) (ImportedEndpoint, string) {
	server := stringValue(in, "server")
	port := portValue(in["server_port"])
	privKey := stringValue(in, "private_key")
	peerPub := stringValue(in, "peer_public_key")
	psk := stringValue(in, "pre_shared_key")
	var localAddrs []string
	var reserved []uint8

	// Support sing-box endpoint format with peers array.
	if peers, ok := in["peers"].([]any); ok && len(peers) > 0 {
		if p0, ok := peers[0].(map[string]any); ok {
			if server == "" {
				server = stringValue(p0, "address")
			}
			if port == 0 {
				port = portValue(p0["port"])
			}
			if peerPub == "" {
				peerPub = stringValue(p0, "public_key")
			}
			if psk == "" {
				psk = stringValue(p0, "pre_shared_key")
			}
			if rawRes, ok := p0["reserved"].([]any); ok {
				for _, item := range rawRes {
					if v, ok := intValue(item); ok && v >= 0 && v <= 255 {
						reserved = append(reserved, uint8(v))
					}
				}
			}
		}
	}
	if !serverValid(server) {
		return ImportedEndpoint{}, "invalid_server"
	}
	if port == 0 {
		return ImportedEndpoint{}, "invalid_port"
	}
	if !validWGKey(privKey) || !validWGKey(peerPub) {
		return ImportedEndpoint{}, "invalid_credentials"
	}
	if psk != "" && !validWGKey(psk) {
		return ImportedEndpoint{}, "invalid_credentials"
	}

	switch addrVal := in["local_address"].(type) {
	case []string:
		localAddrs = append(localAddrs, addrVal...)
	case []any:
		for _, a := range addrVal {
			if s, ok := a.(string); ok && s != "" {
				localAddrs = append(localAddrs, s)
			}
		}
	case string:
		for _, part := range strings.Split(addrVal, ",") {
			if p := strings.TrimSpace(part); p != "" {
				localAddrs = append(localAddrs, p)
			}
		}
	}
	if len(localAddrs) == 0 {
		switch addrVal := in["address"].(type) {
		case []any:
			for _, a := range addrVal {
				if s, ok := a.(string); ok && s != "" {
					localAddrs = append(localAddrs, s)
				}
			}
		case string:
			localAddrs = append(localAddrs, addrVal)
		}
	}
	var validAddrs []string
	for _, a := range localAddrs {
		if strings.Contains(a, "/") {
			if pfx, err := netip.ParsePrefix(a); err == nil {
				validAddrs = append(validAddrs, pfx.String())
			}
		} else if ip, err := netip.ParseAddr(a); err == nil {
			bits := 32
			if ip.Is6() {
				bits = 128
			}
			validAddrs = append(validAddrs, netip.PrefixFrom(ip, bits).String())
		}
	}
	if len(validAddrs) == 0 {
		validAddrs = []string{"10.0.0.2/32"}
	}
	if len(reserved) == 0 {
		if rawRes, ok := in["reserved"].([]any); ok {
			for _, item := range rawRes {
				if v, ok := intValue(item); ok && v >= 0 && v <= 255 {
					reserved = append(reserved, uint8(v))
				}
			}
		} else if rawRes, ok := in["reserved"].([]uint8); ok {
			reserved = append(reserved, rawRes...)
		}
	}
	mtu := 1400
	if m, ok := intValue(in["mtu"]); ok && m >= engine.MinMTU && m <= engine.MaxMTU {
		mtu = m
	}

	name := strings.TrimSpace(stringValue(in, "tag"))
	if !profile.ValidLabel(name, 80, false) {
		name = server
	}
	cc, country := inferCountryFromTag(name)
	spec := engine.OutboundSpec{
		Tag:      "proxy",
		Protocol: engine.ProtocolWireGuard,
		Server:   server,
		Port:     port,
		WireGuard: &engine.WireGuardSpec{
			PrivateKey:    privKey,
			PeerPublicKey: peerPub,
			PreSharedKey:  psk,
			LocalAddress:  validAddrs,
			Reserved:      reserved,
			MTU:           mtu,
		},
	}
	out := map[string]any{
		"type":            "wireguard",
		"tag":             "proxy",
		"server":          server,
		"server_port":     port,
		"private_key":     privKey,
		"peer_public_key": peerPub,
		"local_address":   validAddrs,
		"mtu":             mtu,
	}
	if psk != "" {
		out["pre_shared_key"] = psk
	}
	if len(reserved) > 0 {
		out["reserved"] = reserved
	}
	return ImportedEndpoint{
		Name:      name,
		Protocol:  string(engine.ProtocolWireGuard),
		Transport: "udp",
		TLSMode:   "none",
		Country:   country,
		FlagCC:    cc,
		Spec:      spec,
		Outbound:  out,
	}, ""
}

func validWGKey(k string) bool {
	if len(k) < 42 || len(k) > 45 {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(k)
	}
	return err == nil && len(b) == 32
}

func sanitizeALPN(raw any) ([]string, bool) {
	if raw == nil {
		return nil, true
	}
	var items []string
	switch v := raw.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil, true
		}
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" {
				items = append(items, p)
			}
		}
	case []string:
		items = v
	case []any:
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, false
			}
			items = append(items, strings.TrimSpace(s))
		}
	default:
		return nil, false
	}
	out := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		if !allowedALPNValues[item] {
			return nil, false
		}
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out, true
}

func sanitizeTLS(raw any, kind string) (map[string]any, *engine.TLSSpec, string) {
	if raw == nil {
		return nil, nil, ""
	}
	in, ok := raw.(map[string]any)
	if !ok {
		return nil, nil, "invalid_tls"
	}
	if in["insecure"] == true {
		return nil, nil, "insecure_tls"
	}
	if in["enabled"] != true {
		if in["enabled"] == nil || in["enabled"] == false {
			return nil, nil, ""
		}
		return nil, nil, "invalid_tls"
	}
	if kind == "shadowsocks" || in["certificate"] != nil || in["certificate_path"] != nil ||
		in["certificate_public_key_sha256"] != nil || in["client_certificate"] != nil ||
		in["client_certificate_path"] != nil || in["client_key"] != nil || in["client_key_path"] != nil {
		return nil, nil, "invalid_tls"
	}
	tlsMap := map[string]any{"enabled": true}
	tlsSpec := &engine.TLSSpec{Enabled: true}

	if name := stringValue(in, "server_name"); name != "" {
		if !serverValid(name) {
			return nil, nil, "invalid_tls"
		}
		tlsMap["server_name"] = name
		tlsSpec.ServerName = name
	}
	if alpn, ok := sanitizeALPN(in["alpn"]); !ok {
		return nil, nil, "invalid_tls"
	} else if len(alpn) > 0 {
		tlsMap["alpn"] = alpn
		tlsSpec.ALPN = alpn
	}

	fp := ""
	if utlsMap, ok := in["utls"].(map[string]any); ok {
		fp = strings.ToLower(strings.TrimSpace(stringValue(utlsMap, "fingerprint")))
	}
	if fp == "" {
		fp = strings.ToLower(strings.TrimSpace(stringValue(in, "fingerprint")))
	}
	if fp != "" {
		if !allowedUTLSFingerprints[fp] {
			return nil, nil, "invalid_tls"
		}
		tlsMap["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		tlsSpec.Fingerprint = fp
	}

	if reality, ok := in["reality"].(map[string]any); ok && reality["enabled"] == true {
		key, sid := stringValue(reality, "public_key"), stringValue(reality, "short_id")
		spx := stringValue(reality, "spider_x")
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(key)
		if kind != "vless" || tlsMap["server_name"] == nil || err != nil || len(decoded) != 32 || !shortIDPattern.MatchString(sid) {
			return nil, nil, "invalid_tls"
		}
		if spx != "" && !validSafePath(spx) {
			return nil, nil, "invalid_tls"
		}
		if fp == "" {
			fp = "chrome"
		}
		tlsMap["reality"] = map[string]any{"enabled": true, "public_key": key, "short_id": sid}
		tlsMap["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		tlsSpec.Fingerprint = fp
		tlsSpec.Reality = &engine.RealitySpec{PublicKey: key, ShortID: sid, SpiderX: spx}
	}
	return tlsMap, tlsSpec, ""
}

func endpointFromURI(line string) map[string]any {
	if len(line) > 8192 {
		return map[string]any{"_skip_reason": "malformed_entry"}
	}
	if encoded, ok := strings.CutPrefix(line, "vmess://"); ok {
		var vm map[string]any
		if envelope.DecodeStrict(decodeBase64(encoded), &vm) != nil {
			return map[string]any{"_skip_reason": "malformed_entry"}
		}
		netType := strings.ToLower(strings.TrimSpace(stringValue(vm, "net")))
		if vm["type"] != "none" && vm["type"] != "" && vm["type"] != nil {
			return map[string]any{"_skip_reason": "unsupported_transport"}
		}
		out := map[string]any{
			"type": "vmess", "tag": vm["ps"], "server": vm["add"], "server_port": vm["port"],
			"uuid": vm["id"], "alter_id": vm["aid"], "security": vm["scy"],
		}
		if netType != "" && netType != "tcp" {
			t := map[string]any{"type": netType, "path": vm["path"], "host": vm["host"]}
			if netType == "grpc" {
				t["service_name"] = vm["path"]
			}
			out["transport"] = t
		}
		if vm["tls"] == "tls" {
			tlsObj := map[string]any{"enabled": true, "server_name": vm["sni"], "alpn": vm["alpn"], "fingerprint": vm["fp"]}
			if stringValue(tlsObj, "server_name") == "" && stringValue(vm, "host") != "" {
				tlsObj["server_name"] = vm["host"]
			}
			out["tls"] = tlsObj
		}
		return out
	}

	u, err := url.Parse(line)
	if err != nil {
		return map[string]any{"_skip_reason": "malformed_entry"}
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || (u.Path != "" && u.Path != "/") {
		return map[string]any{"_skip_reason": "malformed_entry"}
	}
	for _, values := range q {
		if len(values) != 1 {
			return map[string]any{"_skip_reason": "malformed_entry"}
		}
	}
	kind := strings.ToLower(u.Scheme)
	if kind == "hy2" {
		kind = "hysteria2"
	}
	host, port := u.Hostname(), u.Port()
	var user, secret string
	if u.User != nil {
		user = u.User.Username()
		secret, _ = u.User.Password()
	}
	out := map[string]any{"type": kind, "tag": u.Fragment, "server": host, "server_port": port}

	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" || q.Get("insecure") == "true" {
		return map[string]any{"_skip_reason": "insecure_tls"}
	}

	switch kind {
	case "ss":
		if q.Has("plugin") {
			return map[string]any{"_skip_reason": "plugin_rejected"}
		}
		out["type"] = "shadowsocks"
		if u.User == nil {
			credentials, endpoint, ok := strings.Cut(string(decodeBase64(u.Host)), "@")
			if !ok {
				return map[string]any{"_skip_reason": "malformed_entry"}
			}
			out["server"], out["server_port"], err = net.SplitHostPort(endpoint)
			if err != nil {
				return map[string]any{"_skip_reason": "malformed_entry"}
			}
			user, secret, _ = strings.Cut(credentials, ":")
		} else if secret == "" {
			user, secret, _ = strings.Cut(string(decodeBase64(user)), ":")
		}
		out["method"], out["password"] = user, secret
		return out

	case "wireguard", "wg":
		out["type"] = "wireguard"
		out["private_key"] = user
		if secret != "" {
			out["private_key"] = user + ":" + secret
		}
		out["peer_public_key"] = q.Get("publickey")
		if out["peer_public_key"] == "" {
			out["peer_public_key"] = q.Get("pbk")
		}
		out["pre_shared_key"] = q.Get("presharedkey")
		if out["pre_shared_key"] == "" {
			out["pre_shared_key"] = q.Get("psk")
		}
		if addr := q.Get("address"); addr != "" {
			out["local_address"] = addr
		}
		if res := q.Get("reserved"); res != "" {
			var parsed []uint8
			for _, part := range strings.Split(res, ",") {
				v, convErr := strconv.Atoi(strings.TrimSpace(part))
				if convErr != nil || v < 0 || v > 255 {
					return map[string]any{"_skip_reason": "invalid_credentials"}
				}
				parsed = append(parsed, uint8(v))
			}
			out["reserved"] = parsed
		}
		if mtu := q.Get("mtu"); mtu != "" {
			out["mtu"] = mtu
		}
		return out

	case "shadowtls":
		out["type"] = "shadowtls"
		out["version"] = 3
		if v := q.Get("version"); v != "" {
			out["version"] = v
		}
		out["password"] = user
		if secret != "" {
			out["inner_password"] = secret
		} else {
			out["inner_password"] = q.Get("inner_password")
		}
		out["server_name"] = q.Get("sni")
		out["inner_protocol"] = q.Get("inner_protocol")
		out["inner_method"] = q.Get("inner_method")
		return out

	case "vless":
		if (q.Get("encryption") != "" && q.Get("encryption") != "none") ||
			(q.Get("headerType") != "" && q.Get("headerType") != "none") || secret != "" {
			return map[string]any{"_skip_reason": "invalid_credentials"}
		}
		out["uuid"] = user
		out["flow"] = q.Get("flow")
		if pe := q.Get("packetEncoding"); pe != "" {
			out["packet_encoding"] = pe
		} else if pe := q.Get("packet_encoding"); pe != "" {
			out["packet_encoding"] = pe
		}
		if t := parseURITransport(q); t != nil {
			out["transport"] = t
		}

	case "trojan":
		if secret != "" {
			user += ":" + secret
		}
		out["password"] = user
		if t := parseURITransport(q); t != nil {
			out["transport"] = t
		}

	case "hysteria2":
		if secret != "" {
			user += ":" + secret
		}
		out["password"] = user
		if q.Get("obfs") != "" {
			out["obfs"] = map[string]any{"type": q.Get("obfs"), "password": q.Get("obfs-password")}
		}
		if up := q.Get("upmbps"); up != "" {
			out["up_mbps"] = up
		}
		if down := q.Get("downmbps"); down != "" {
			out["down_mbps"] = down
		}

	case "anytls":
		if secret != "" {
			user += ":" + secret
		}
		out["password"] = user

	case "tuic":
		out["uuid"], out["password"] = user, secret

	default:
		return map[string]any{"_skip_reason": "unsupported_protocol"}
	}

	switch security := q.Get("security"); security {
	case "", "none", "tls", "reality":
		if security == "tls" || security == "reality" || kind != "vless" {
			tlsObj := map[string]any{"enabled": true, "server_name": q.Get("sni")}
			if alpn := q.Get("alpn"); alpn != "" {
				tlsObj["alpn"] = alpn
			}
			if fp := q.Get("fp"); fp != "" {
				tlsObj["fingerprint"] = fp
			}
			if security == "reality" {
				tlsObj["reality"] = map[string]any{
					"enabled":    true,
					"public_key": q.Get("pbk"),
					"short_id":   q.Get("sid"),
					"spider_x":   q.Get("spx"),
				}
			}
			out["tls"] = tlsObj
		}
	default:
		return map[string]any{"_skip_reason": "invalid_tls"}
	}
	return out
}

func parseURITransport(q url.Values) map[string]any {
	tType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if tType == "" || tType == "tcp" || tType == "raw" {
		return nil
	}
	t := map[string]any{
		"type":         tType,
		"path":         q.Get("path"),
		"host":         q.Get("host"),
		"service_name": q.Get("serviceName"),
		"mode":         q.Get("mode"),
	}
	if t["service_name"] == "" {
		t["service_name"] = q.Get("service_name")
	}
	if ed := q.Get("ed"); ed != "" {
		t["early_data"] = ed
	}
	return t
}

func parseClash(raw []byte) ([]map[string]any, bool, error) {
	var doc, trailing yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&doc) != nil || decoder.Decode(&trailing) != io.EOF || len(doc.Content) != 1 {
		return nil, false, ErrImport
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || !safeYAML(root, 0) {
		return nil, false, ErrImport
	}
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value != "proxies" {
			continue
		}
		proxies := root.Content[i+1]
		if proxies.Kind != yaml.SequenceNode {
			return nil, false, ErrImport
		}
		truncated := false
		items := proxies.Content
		if len(items) > maxImportedEndpoints {
			items = items[:maxImportedEndpoints]
			truncated = true
		}
		var out []map[string]any
		for _, entry := range items {
			var fields map[string]any
			if entry.Kind != yaml.MappingNode || entry.Decode(&fields) != nil {
				out = append(out, nil)
				continue
			}
			out = append(out, clashEndpoint(fields))
		}
		return out, truncated, nil
	}
	return nil, false, ErrImport
}

func safeYAML(node *yaml.Node, depth int) bool {
	if depth > 24 || node.Kind == yaml.AliasNode || node.Anchor != "" || node.Tag == "!!merge" {
		return false
	}
	for _, child := range node.Content {
		if !safeYAML(child, depth+1) {
			return false
		}
	}
	if node.Kind == yaml.MappingNode {
		keys := make(map[string]bool, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || keys[key.Value] {
				return false
			}
			keys[key.Value] = true
		}
	}
	return true
}

func clashEndpoint(fields map[string]any) map[string]any {
	kind := strings.ToLower(strings.TrimSpace(stringValue(fields, "type")))
	network := strings.ToLower(strings.TrimSpace(stringValue(fields, "network")))
	if fields["skip-cert-verify"] == true {
		return map[string]any{"_skip_reason": "insecure_tls"}
	}
	if fields["dialer-proxy"] != nil {
		return map[string]any{"_skip_reason": "detour_rejected"}
	}
	if kind == "ss" {
		kind = "shadowsocks"
	}
	if kind == "hy2" {
		kind = "hysteria2"
	}
	if kind == "wireguard" {
		return map[string]any{
			"type":            "wireguard",
			"tag":             fields["name"],
			"server":          fields["server"],
			"server_port":     fields["port"],
			"private_key":     fields["private-key"],
			"peer_public_key": fields["public-key"],
			"pre_shared_key":  fields["pre-shared-key"],
			"local_address":   fields["ip"],
			"reserved":        fields["reserved"],
			"mtu":             fields["mtu"],
		}
	}
	if kind == "shadowtls" {
		return map[string]any{
			"type":           "shadowtls",
			"tag":            fields["name"],
			"server":         fields["server"],
			"server_port":    fields["port"],
			"version":        fields["version"],
			"password":       fields["password"],
			"server_name":    fields["sni"],
			"inner_protocol": fields["inner-protocol"],
			"inner_password": fields["inner-password"],
			"inner_method":   fields["inner-method"],
		}
	}

	out := map[string]any{
		"type": kind, "tag": fields["name"], "server": fields["server"], "server_port": fields["port"],
		"uuid": fields["uuid"], "flow": fields["flow"], "security": fields["cipher"], "alter_id": fields["alterId"],
		"method": fields["cipher"], "password": fields["password"], "plugin": fields["plugin"],
		"packet_encoding": fields["packet-encoding"],
	}
	if network != "" && network != "tcp" {
		t := map[string]any{"type": network}
		switch network {
		case "ws":
			if opts, ok := fields["ws-opts"].(map[string]any); ok {
				t["path"] = opts["path"]
				if hdrs, ok := opts["headers"].(map[string]any); ok {
					t["host"] = hdrs["Host"]
				}
				t["max_early_data"] = opts["max-early-data"]
			}
		case "grpc":
			if opts, ok := fields["grpc-opts"].(map[string]any); ok {
				t["service_name"] = opts["grpc-service-name"]
			}
		case "httpupgrade":
			if opts, ok := fields["httpupgrade-opts"].(map[string]any); ok {
				t["path"] = opts["path"]
				t["host"] = opts["host"]
			}
		case "xhttp", "splithttp":
			if opts, ok := fields["xhttp-opts"].(map[string]any); ok {
				t["path"] = opts["path"]
				t["host"] = opts["host"]
				t["mode"] = opts["mode"]
			}
		case "h2", "http":
			if opts, ok := fields["h2-opts"].(map[string]any); ok {
				t["path"] = opts["path"]
				t["host"] = opts["host"]
			}
		}
		out["transport"] = t
	}

	if fields["tls"] == true || kind == "trojan" || kind == "hysteria2" || kind == "anytls" || kind == "tuic" {
		name := stringValue(fields, "servername")
		if name == "" {
			name = stringValue(fields, "sni")
		}
		tlsObj := map[string]any{"enabled": true, "server_name": name, "alpn": fields["alpn"], "fingerprint": fields["client-fingerprint"]}
		if reality, ok := fields["reality-opts"].(map[string]any); ok {
			tlsObj["reality"] = map[string]any{
				"enabled":    true,
				"public_key": reality["public-key"],
				"short_id":   reality["short-id"],
				"spider_x":   reality["spider-x"],
			}
		}
		out["tls"] = tlsObj
	}
	if kind == "hysteria2" {
		if fields["obfs"] != nil {
			out["obfs"] = map[string]any{"type": fields["obfs"], "password": fields["obfs-password"]}
		}
		if fields["up"] != nil {
			out["up_mbps"] = fields["up"]
		}
		if fields["down"] != nil {
			out["down_mbps"] = fields["down"]
		}
	}
	return out
}
