//go:build engine_singbox

package singbox

import (
	"encoding/json"
	"fmt"
	"strings"

	"netode.local/netcore/common/routing"
	"netode.local/netcore/engine"
)

const (
	tagProxy        = "proxy"
	tagDirect       = "direct"
	tagLanProxyIn   = "lan-proxy-in"
	tagShadowTLSOut = "shadowtls-out"
	tagBootstrapDNS = "bootstrap-dns"
	tagTunnelDNS    = "netode-dns-vpn"
	tagFakeIPDNS    = "netode-dns-fakeip"
)

func composeSingBoxConfig(cfg engine.NeutralConfig) ([]byte, error) {
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return nil, err
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = engine.DefaultMTU
	}
	tunAddr := cfg.TunAddress
	if tunAddr == "" {
		tunAddr = routing.RandomTunAddress(nil)
	}

	outbounds, endpoints, err := buildOutbounds(cfg.Outbound)
	if err != nil {
		return nil, err
	}

	directSuffixes, directDomains, directKeywords, directCIDRs, proxySuffixes, proxyDomains, proxyCIDRs := collectRoutingSets(cfg)
	hasDirect := !cfg.StrictMode && (len(directSuffixes) > 0 || len(directDomains) > 0 || len(directKeywords) > 0 || len(directCIDRs) > 0 || cfg.AllowLAN)
	if hasDirect {
		outbounds = append(outbounds, map[string]any{
			"type": "direct",
			"tag":  tagDirect,
		})
	}

	dnsServers := []any{
		map[string]any{"type": "local", "tag": tagBootstrapDNS},
		map[string]any{
			"type":   "https",
			"tag":    tagTunnelDNS,
			"server": "1.1.1.1",
			"path":   "/dns-query",
			"detour": tagProxy,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": "cloudflare-dns.com",
			},
		},
		map[string]any{
			"type":        "fakeip",
			"tag":         tagFakeIPDNS,
			"inet4_range": engine.DefaultFakeIPv4Range,
		},
	}

	dnsRules := []any{}
	if !cfg.StrictMode {
		if len(directDomains) > 0 {
			dnsRules = append(dnsRules, map[string]any{
				"domain": directDomains,
				"action": "route",
				"server": tagBootstrapDNS,
			})
		}
		if len(directSuffixes) > 0 {
			dnsRules = append(dnsRules, map[string]any{
				"domain_suffix": directSuffixes,
				"action":        "route",
				"server":        tagBootstrapDNS,
			})
		}
	}
	dnsRules = append(dnsRules, map[string]any{
		"query_type":  []string{"A"},
		"action":      "route",
		"server":      tagFakeIPDNS,
		"rewrite_ttl": 60,
	})
	if cfg.Routing.RejectIPv6 {
		dnsRules = append(dnsRules, map[string]any{
			"query_type": []string{"AAAA", "HTTPS", "SVCB", "ANY"},
			"action":     "predefined",
			"rcode":      "NOERROR",
		})
	}

	lanProxyEnabled := cfg.LanProxy != nil && cfg.LanProxy.Enabled
	routeRules := []any{}
	if lanProxyEnabled {
		routeRules = append(routeRules,
			map[string]any{
				"type": "logical",
				"mode": "and",
				"rules": []map[string]any{
					{"inbound": []string{tagLanProxyIn}},
					{"source_ip_cidr": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"}, "invert": true},
				},
				"action": "reject",
			},
			map[string]any{
				"inbound": []string{tagLanProxyIn},
				"ip_cidr": []string{"127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "::1/128", "fe80::/10"},
				"action":  "reject",
			},
		)
		if !cfg.AllowLAN || cfg.StrictMode {
			routeRules = append(routeRules, map[string]any{
				"inbound": []string{tagLanProxyIn},
				"ip_cidr": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
				"action":  "reject",
			})
		}
	}
	if cfg.Routing.RejectIPv6 {
		routeRules = append(routeRules, map[string]any{"ip_version": 6, "action": "reject"})
	}
	routeRules = append(routeRules,
		map[string]any{"ip_cidr": []string{engine.DefaultFakeIPv4Range}, "action": "reject"},
		map[string]any{"port": []int{53}, "action": "hijack-dns"},
		map[string]any{"port": []int{853}, "action": "route", "outbound": tagProxy},
	)
	if len(proxyDomains) > 0 {
		routeRules = append(routeRules, map[string]any{"domain": proxyDomains, "action": "route", "outbound": tagProxy})
	}
	if len(proxySuffixes) > 0 {
		routeRules = append(routeRules, map[string]any{"domain_suffix": proxySuffixes, "action": "route", "outbound": tagProxy})
	}
	if len(proxyCIDRs) > 0 {
		routeRules = append(routeRules, map[string]any{"ip_cidr": proxyCIDRs, "action": "route", "outbound": tagProxy})
	}
	if hasDirect {
		if len(directDomains) > 0 {
			routeRules = append(routeRules, map[string]any{"domain": directDomains, "action": "route", "outbound": tagDirect})
		}
		if len(directSuffixes) > 0 {
			routeRules = append(routeRules, map[string]any{"domain_suffix": directSuffixes, "action": "route", "outbound": tagDirect})
		}
		if len(directKeywords) > 0 {
			routeRules = append(routeRules, map[string]any{"domain_keyword": directKeywords, "action": "route", "outbound": tagDirect})
		}
		if len(directCIDRs) > 0 {
			routeRules = append(routeRules, map[string]any{"ip_cidr": directCIDRs, "action": "route", "outbound": tagDirect})
		}
		if cfg.AllowLAN {
			routeRules = append(routeRules, map[string]any{
				"ip_cidr":  []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
				"action":   "route",
				"outbound": tagDirect,
			})
		}
	}

	inbounds := []any{
		map[string]any{
			"type":         "tun",
			"tag":          "tun-in",
			"address":      []string{tunAddr},
			"mtu":          mtu,
			"auto_route":   true,
			"strict_route": true,
			"stack":        "gvisor",
		},
	}
	if lanProxyEnabled {
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         tagLanProxyIn,
			"listen":      "0.0.0.0",
			"listen_port": cfg.LanProxy.Port,
			"reuse_addr":  true,
		})
	}

	doc := map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{
			"servers":         dnsServers,
			"rules":           dnsRules,
			"final":           tagTunnelDNS,
			"reverse_mapping": false,
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"rules":                   routeRules,
			"final":                   tagProxy,
			"auto_detect_interface":   true,
			"default_domain_resolver": tagBootstrapDNS,
		},
	}
	if len(endpoints) > 0 {
		doc["endpoints"] = endpoints
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if err := verifySingBoxSanitized(raw, lanProxyEnabled); err != nil {
		return nil, err
	}
	return raw, nil
}

func collectRoutingSets(cfg engine.NeutralConfig) (
	directSuffixes, directDomains, directKeywords, directCIDRs,
	proxySuffixes, proxyDomains, proxyCIDRs []string,
) {
	if !cfg.StrictMode {
		seenSuffix := map[string]bool{}
		addSuffix := func(s string) {
			s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), ".")
			if s != "" && !seenSuffix[s] {
				seenSuffix[s] = true
				directSuffixes = append(directSuffixes, s)
			}
		}
		if cfg.Routing.RussianDirectEnabled {
			for _, s := range routing.EmbeddedRussianDirectSuffixes() {
				addSuffix(s)
			}
		}
		for _, s := range cfg.Routing.DirectDomainSuffixes {
			addSuffix(s)
		}
		directKeywords = append(directKeywords, cfg.Routing.DirectDomainKeywords...)
		directCIDRs = append(directCIDRs, cfg.Routing.DirectCIDRs...)
	}
	proxySuffixes = append(proxySuffixes, cfg.Routing.ProxyDomainSuffixes...)
	proxyCIDRs = append(proxyCIDRs, cfg.Routing.ProxyCIDRs...)

	for _, r := range cfg.Routing.CustomRules {
		val := strings.TrimSpace(r.Value)
		if val == "" {
			continue
		}
		switch r.Action {
		case "proxy":
			switch r.MatchType {
			case "domain":
				proxyDomains = append(proxyDomains, val)
			case "domain_suffix":
				proxySuffixes = append(proxySuffixes, val)
			case "ip_cidr":
				proxyCIDRs = append(proxyCIDRs, val)
			}
		case "direct":
			if cfg.StrictMode {
				continue
			}
			switch r.MatchType {
			case "domain":
				directDomains = append(directDomains, val)
			case "domain_suffix":
				directSuffixes = append(directSuffixes, val)
			case "ip_cidr":
				directCIDRs = append(directCIDRs, val)
			}
		}
	}
	return
}

func buildOutbounds(spec engine.OutboundSpec) (outbounds []any, endpoints []any, err error) {
	tag := spec.Tag
	if tag == "" {
		tag = tagProxy
	}
	switch spec.Protocol {
	case engine.ProtocolVLESSRealityTCP, engine.ProtocolVLESSRealityXHTTP, engine.ProtocolVLESS:
		if spec.VLESS == nil {
			return nil, nil, fmt.Errorf("%w: missing vless spec", engine.ErrInvalidConfig)
		}
		ob := map[string]any{
			"type":        "vless",
			"tag":         tag,
			"server":      spec.Server,
			"server_port": spec.Port,
			"uuid":        spec.VLESS.UUID,
		}
		if spec.VLESS.Flow != "" {
			ob["flow"] = spec.VLESS.Flow
		}
		if spec.VLESS.PacketEncoding != "" {
			ob["packet_encoding"] = spec.VLESS.PacketEncoding
		}
		if tlsObj := buildSingBoxTLS(spec.TLS); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		if trObj, trErr := buildSingBoxTransport(spec.Transport); trErr != nil {
			return nil, nil, trErr
		} else if trObj != nil {
			ob["transport"] = trObj
		}
		return []any{ob}, nil, nil

	case engine.ProtocolShadowTLSv3:
		if spec.ShadowTLS == nil || spec.ShadowTLS.Version != 3 {
			return nil, nil, fmt.Errorf("%w: invalid shadowtls spec", engine.ErrInvalidConfig)
		}
		st := spec.ShadowTLS
		fp := "firefox"
		if spec.TLS != nil && strings.TrimSpace(spec.TLS.Fingerprint) != "" {
			fp = strings.TrimSpace(spec.TLS.Fingerprint)
		}
		outer := map[string]any{
			"type":        "shadowtls",
			"tag":         tagShadowTLSOut,
			"server":      spec.Server,
			"server_port": spec.Port,
			"version":     3,
			"password":    st.Password,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": st.ServerName,
				"utls":        map[string]any{"enabled": true, "fingerprint": fp},
			},
		}
		var inner map[string]any
		switch st.InnerProtocol {
		case "trojan":
			inner = map[string]any{
				"type":     "trojan",
				"tag":      tag,
				"detour":   tagShadowTLSOut,
				"password": st.InnerPassword,
			}
		case "shadowsocks":
			inner = map[string]any{
				"type":     "shadowsocks",
				"tag":      tag,
				"detour":   tagShadowTLSOut,
				"method":   st.InnerMethod,
				"password": st.InnerPassword,
				"multiplex": map[string]any{
					"enabled":         true,
					"protocol":        "h2mux",
					"max_connections": 1,
				},
			}
		default:
			return nil, nil, fmt.Errorf("%w: unsupported shadowtls inner protocol %q", engine.ErrInvalidConfig, st.InnerProtocol)
		}
		return []any{inner, outer}, nil, nil

	case engine.ProtocolHysteria2:
		if spec.Hysteria2 == nil {
			return nil, nil, fmt.Errorf("%w: missing hysteria2 spec", engine.ErrInvalidConfig)
		}
		hy := spec.Hysteria2
		ob := map[string]any{
			"type":        "hysteria2",
			"tag":         tag,
			"server":      spec.Server,
			"server_port": spec.Port,
			"password":    hy.Password,
		}
		if hy.UpMbps > 0 {
			ob["up_mbps"] = hy.UpMbps
		}
		if hy.DownMbps > 0 {
			ob["down_mbps"] = hy.DownMbps
		}
		if hy.ObfsType == "salamander" && hy.ObfsPassword != "" {
			ob["obfs"] = map[string]any{"type": "salamander", "password": hy.ObfsPassword}
		}
		tlsObj := map[string]any{"enabled": true}
		if hy.ServerName != "" {
			tlsObj["server_name"] = hy.ServerName
		} else if spec.TLS != nil && spec.TLS.ServerName != "" {
			tlsObj["server_name"] = spec.TLS.ServerName
		}
		if len(hy.ALPN) > 0 {
			tlsObj["alpn"] = hy.ALPN
		} else if spec.TLS != nil && len(spec.TLS.ALPN) > 0 {
			tlsObj["alpn"] = spec.TLS.ALPN
		}
		ob["tls"] = tlsObj
		return []any{ob}, nil, nil

	case engine.ProtocolVMess:
		if spec.VMess == nil {
			return nil, nil, fmt.Errorf("%w: missing vmess spec", engine.ErrInvalidConfig)
		}
		sec := spec.VMess.Security
		if sec == "" {
			sec = "auto"
		}
		ob := map[string]any{
			"type":        "vmess",
			"tag":         tag,
			"server":      spec.Server,
			"server_port": spec.Port,
			"uuid":        spec.VMess.UUID,
			"security":    sec,
		}
		if tlsObj := buildSingBoxTLS(spec.TLS); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		if trObj, trErr := buildSingBoxTransport(spec.Transport); trErr != nil {
			return nil, nil, trErr
		} else if trObj != nil {
			ob["transport"] = trObj
		}
		return []any{ob}, nil, nil

	case engine.ProtocolTrojan:
		if spec.Trojan == nil {
			return nil, nil, fmt.Errorf("%w: missing trojan spec", engine.ErrInvalidConfig)
		}
		ob := map[string]any{
			"type":        "trojan",
			"tag":         tag,
			"server":      spec.Server,
			"server_port": spec.Port,
			"password":    spec.Trojan.Password,
		}
		if tlsObj := buildSingBoxTLS(spec.TLS); tlsObj != nil {
			ob["tls"] = tlsObj
		} else {
			ob["tls"] = map[string]any{"enabled": true, "server_name": spec.Server}
		}
		if trObj, trErr := buildSingBoxTransport(spec.Transport); trErr != nil {
			return nil, nil, trErr
		} else if trObj != nil {
			ob["transport"] = trObj
		}
		return []any{ob}, nil, nil

	case engine.ProtocolShadowsocks:
		if spec.Shadowsocks == nil {
			return nil, nil, fmt.Errorf("%w: missing shadowsocks spec", engine.ErrInvalidConfig)
		}
		ob := map[string]any{
			"type":        "shadowsocks",
			"tag":         tag,
			"server":      spec.Server,
			"server_port": spec.Port,
			"method":      spec.Shadowsocks.Method,
			"password":    spec.Shadowsocks.Password,
		}
		return []any{ob}, nil, nil

	case engine.ProtocolAnyTLS:
		if spec.AnyTLS == nil {
			return nil, nil, fmt.Errorf("%w: missing anytls spec", engine.ErrInvalidConfig)
		}
		ob := map[string]any{
			"type":        "anytls",
			"tag":         tag,
			"server":      spec.Server,
			"server_port": spec.Port,
			"password":    spec.AnyTLS.Password,
		}
		if tlsObj := buildSingBoxTLS(spec.TLS); tlsObj != nil {
			ob["tls"] = tlsObj
		} else {
			ob["tls"] = map[string]any{"enabled": true, "server_name": spec.Server}
		}
		return []any{ob}, nil, nil

	case engine.ProtocolWireGuard:
		if spec.WireGuard == nil {
			return nil, nil, fmt.Errorf("%w: missing wireguard spec", engine.ErrInvalidConfig)
		}
		wg := spec.WireGuard
		peer := map[string]any{
			"address":     spec.Server,
			"port":        spec.Port,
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
		ep := map[string]any{
			"type":        "wireguard",
			"tag":         tag,
			"address":     wg.LocalAddress,
			"private_key": wg.PrivateKey,
			"peers":       []any{peer},
		}
		if wg.MTU > 0 {
			ep["mtu"] = wg.MTU
		}
		return []any{}, []any{ep}, nil

	default:
		return nil, nil, fmt.Errorf("%w: %s", engine.ErrUnsupportedProtocol, spec.Protocol)
	}
}

func buildSingBoxTLS(tlsSpec *engine.TLSSpec) map[string]any {
	if tlsSpec == nil || !tlsSpec.Enabled {
		return nil
	}
	out := map[string]any{"enabled": true}
	if tlsSpec.ServerName != "" {
		out["server_name"] = tlsSpec.ServerName
	}
	if len(tlsSpec.ALPN) > 0 {
		out["alpn"] = tlsSpec.ALPN
	}
	if tlsSpec.Fingerprint != "" {
		out["utls"] = map[string]any{"enabled": true, "fingerprint": tlsSpec.Fingerprint}
	}
	if tlsSpec.Reality != nil {
		out["reality"] = map[string]any{
			"enabled":    true,
			"public_key": tlsSpec.Reality.PublicKey,
			"short_id":   tlsSpec.Reality.ShortID,
		}
		if out["utls"] == nil {
			out["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		}
	}
	return out
}

func buildSingBoxTransport(tr *engine.TransportSpec) (map[string]any, error) {
	if tr == nil || tr.Type == "" || tr.Type == engine.TransportTCP || tr.Type == engine.TransportUDP {
		return nil, nil
	}
	switch tr.Type {
	case engine.TransportWS:
		path := tr.Path
		if path == "" {
			path = "/"
		}
		out := map[string]any{"type": "ws", "path": path}
		if tr.Host != "" {
			out["headers"] = map[string]any{"Host": tr.Host}
		}
		if tr.EarlyData > 0 {
			out["max_early_data"] = tr.EarlyData
			out["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		return out, nil
	case engine.TransportGRPC:
		out := map[string]any{"type": "grpc"}
		if tr.ServiceName != "" {
			out["service_name"] = tr.ServiceName
		}
		return out, nil
	case engine.TransportHTTPUpgrade:
		path := tr.Path
		if path == "" {
			path = "/"
		}
		out := map[string]any{"type": "httpupgrade", "path": path}
		if tr.Host != "" {
			out["host"] = tr.Host
		}
		return out, nil
	case engine.TransportXHTTP, engine.TransportH2:
		path := tr.Path
		if path == "" {
			path = "/"
		}
		out := map[string]any{"type": "http", "path": path}
		if tr.Host != "" {
			out["host"] = []string{tr.Host}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unsupported transport %q", engine.ErrInvalidConfig, tr.Type)
	}
}

func verifySingBoxSanitized(raw []byte, allowLanProxy bool) error {
	var parsed struct {
		Inbounds     []map[string]any `json:"inbounds"`
		Experimental any              `json:"experimental"`
		DNS          struct {
			Servers []map[string]any `json:"servers"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("%w: invalid generated json: %v", engine.ErrInvalidConfig, err)
	}
	if !allowLanProxy {
		if len(parsed.Inbounds) != 1 || parsed.Inbounds[0]["type"] != "tun" {
			return fmt.Errorf("%w: non-TUN inbound detected", engine.ErrInvalidConfig)
		}
	} else {
		if len(parsed.Inbounds) != 2 || parsed.Inbounds[0]["type"] != "tun" ||
			parsed.Inbounds[1]["type"] != "mixed" || parsed.Inbounds[1]["tag"] != tagLanProxyIn {
			return fmt.Errorf("%w: unexpected LAN proxy inbound configuration", engine.ErrInvalidConfig)
		}
		portVal, _ := parsed.Inbounds[1]["listen_port"].(float64)
		if int(portVal) < engine.MinLANProxyPort || int(portVal) > engine.MaxLANProxyPort {
			return fmt.Errorf("%w: LAN proxy port out of bounds", engine.ErrInvalidConfig)
		}
	}
	if parsed.Experimental != nil {
		return fmt.Errorf("%w: experimental API section forbidden", engine.ErrInvalidConfig)
	}
	hasFakeIP := false
	for _, s := range parsed.DNS.Servers {
		t, _ := s["type"].(string)
		srv, _ := s["server"].(string)
		if (t == "udp" || t == "tcp") && srv == "1.1.1.1" {
			return fmt.Errorf("%w: plain udp/tcp 1.1.1.1 DNS forbidden", engine.ErrInvalidConfig)
		}
		if t == "fakeip" && s["inet4_range"] == engine.DefaultFakeIPv4Range {
			hasFakeIP = true
		}
	}
	if !hasFakeIP {
		return fmt.Errorf("%w: FakeIP missing from generated sing-box config", engine.ErrInvalidConfig)
	}
	return nil
}
