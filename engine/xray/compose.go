//go:build engine_xray

package xray

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"netode.local/netcore/common/routing"
	"netode.local/netcore/engine"
)

const (
	tagProxy      = "proxy"
	tagDirect     = "direct"
	tagBlock      = "block"
	tagLanSocksIn = "lan-socks-in"
	tagLanHttpIn  = "lan-http-in"
)

func composeXrayConfig(cfg engine.NeutralConfig) ([]byte, error) {
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return nil, err
	}
	if cfg.Outbound.Protocol == engine.ProtocolShadowTLSv3 || cfg.Outbound.Protocol == engine.ProtocolAnyTLS {
		return nil, fmt.Errorf("%w: %s", engine.ErrUnsupportedProtocol, cfg.Outbound.Protocol)
	}

	proxyOutbound, err := buildXrayOutbound(cfg.Outbound)
	if err != nil {
		return nil, err
	}

	directDomains, directCIDRs, proxyDomains, proxyCIDRs := collectXrayRoutingSets(cfg)
	hasDirect := !cfg.StrictMode && (len(directDomains) > 0 || len(directCIDRs) > 0 || cfg.AllowLAN)

	outbounds := []any{proxyOutbound}
	if hasDirect {
		outbounds = append(outbounds, map[string]any{
			"tag":      tagDirect,
			"protocol": "freedom",
			"settings": map[string]any{},
		})
	}
	outbounds = append(outbounds, map[string]any{
		"tag":      tagBlock,
		"protocol": "blackhole",
		"settings": map[string]any{},
	})

	queryStrategy := "UseIP"
	if cfg.Routing.RejectIPv6 {
		queryStrategy = "UseIPv4"
	}

	dnsServers := []any{
		"fakedns",
		"https+local://1.1.1.1/dns-query",
		"localhost",
	}

	lanProxyEnabled := cfg.LanProxy != nil && cfg.LanProxy.Enabled
	inbounds := []any{}
	rules := []any{}
	if lanProxyEnabled {
		socksPort := cfg.LanProxy.Port
		httpPort := cfg.LanProxy.HTTPPort()
		inbounds = append(inbounds,
			map[string]any{
				"tag":      tagLanSocksIn,
				"listen":   "0.0.0.0",
				"port":     socksPort,
				"protocol": "socks",
				"settings": map[string]any{"auth": "noauth", "udp": true},
			},
			map[string]any{
				"tag":      tagLanHttpIn,
				"listen":   "0.0.0.0",
				"port":     httpPort,
				"protocol": "http",
				"settings": map[string]any{},
			},
		)
		lanTags := []string{tagLanSocksIn, tagLanHttpIn}
		allowedSources := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"}
		// Anti-SSRF block for LAN proxy clients.
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  lanTags,
			"ip":          []string{"127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "::1/128", "fe80::/10"},
			"outboundTag": tagBlock,
		})
		if !cfg.AllowLAN || cfg.StrictMode {
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  lanTags,
				"ip":          []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
				"outboundTag": tagBlock,
			})
		}
		if cfg.Routing.RejectIPv6 {
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  lanTags,
				"ip":          []string{"::/0"},
				"outboundTag": tagBlock,
			})
		}
		// Explicit proxy overrides for verified RFC1918 LAN clients.
		if len(proxyDomains) > 0 {
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  lanTags,
				"source":      allowedSources,
				"domain":      proxyDomains,
				"outboundTag": tagProxy,
			})
		}
		if len(proxyCIDRs) > 0 {
			rules = append(rules, map[string]any{
				"type":        "field",
				"inboundTag":  lanTags,
				"source":      allowedSources,
				"ip":          proxyCIDRs,
				"outboundTag": tagProxy,
			})
		}
		if hasDirect {
			if len(directDomains) > 0 {
				rules = append(rules, map[string]any{
					"type":        "field",
					"inboundTag":  lanTags,
					"source":      allowedSources,
					"domain":      directDomains,
					"outboundTag": tagDirect,
				})
			}
			if len(directCIDRs) > 0 {
				rules = append(rules, map[string]any{
					"type":        "field",
					"inboundTag":  lanTags,
					"source":      allowedSources,
					"ip":          directCIDRs,
					"outboundTag": tagDirect,
				})
			}
		}
		// Default route for verified RFC1918 LAN clients -> proxy.
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  lanTags,
			"source":      allowedSources,
			"outboundTag": tagProxy,
		})
		// Catch-all block for any non-RFC1918 source reaching LAN proxy inbounds.
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  lanTags,
			"outboundTag": tagBlock,
		})
	}
	if cfg.Routing.RejectIPv6 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"ip":          []string{"::/0"},
			"outboundTag": tagBlock,
		})
	}
	if len(proxyDomains) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"domain":      proxyDomains,
			"outboundTag": tagProxy,
		})
	}
	if len(proxyCIDRs) > 0 {
		rules = append(rules, map[string]any{
			"type":        "field",
			"ip":          proxyCIDRs,
			"outboundTag": tagProxy,
		})
	}
	if hasDirect {
		if len(directDomains) > 0 {
			rules = append(rules, map[string]any{
				"type":        "field",
				"domain":      directDomains,
				"outboundTag": tagDirect,
			})
		}
		if len(directCIDRs) > 0 {
			rules = append(rules, map[string]any{
				"type":        "field",
				"ip":          directCIDRs,
				"outboundTag": tagDirect,
			})
		}
		if cfg.AllowLAN {
			rules = append(rules, map[string]any{
				"type":        "field",
				"ip":          []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
				"outboundTag": tagDirect,
			})
		}
	}
	rules = append(rules, map[string]any{
		"type":        "field",
		"network":     "tcp,udp",
		"outboundTag": tagProxy,
	})

	doc := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
			"access":   "none",
			"error":    "none",
		},
		"inbounds": inbounds,
		"fakedns": []any{
			map[string]any{
				"ipPool":   engine.DefaultFakeIPv4Range,
				"poolSize": 32768,
			},
		},
		"dns": map[string]any{
			"servers":       dnsServers,
			"queryStrategy": queryStrategy,
		},
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if err := verifyXraySanitized(raw, lanProxyEnabled); err != nil {
		return nil, err
	}
	return raw, nil
}

func composeSingleOutboundXrayConfig(spec engine.OutboundSpec) ([]byte, error) {
	if spec.Server == "" || spec.Port == 0 || spec.Protocol == "" {
		return nil, engine.ErrInvalidConfig
	}
	if spec.Protocol == engine.ProtocolShadowTLSv3 || spec.Protocol == engine.ProtocolAnyTLS {
		return nil, fmt.Errorf("%w: %s", engine.ErrUnsupportedProtocol, spec.Protocol)
	}
	ob, err := buildXrayOutbound(spec)
	if err != nil {
		return nil, err
	}
	doc := map[string]any{
		"log": map[string]any{
			"loglevel": "none",
			"access":   "none",
			"error":    "none",
		},
		"inbounds":  []any{},
		"outbounds": []any{ob},
	}
	return json.Marshal(doc)
}

func collectXrayRoutingSets(cfg engine.NeutralConfig) (directDomains, directCIDRs, proxyDomains, proxyCIDRs []string) {
	seenDirect := map[string]bool{}
	addDirectDomain := func(entry string) {
		if entry != "" && !seenDirect[entry] {
			seenDirect[entry] = true
			directDomains = append(directDomains, entry)
		}
	}
	if !cfg.StrictMode {
		if cfg.Routing.RussianDirectEnabled {
			for _, s := range routing.EmbeddedRussianDirectSuffixes() {
				addDirectDomain("domain:" + s)
			}
		}
		for _, s := range cfg.Routing.DirectDomainSuffixes {
			s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), ".")
			if s != "" {
				addDirectDomain("domain:" + s)
			}
		}
		for _, kw := range cfg.Routing.DirectDomainKeywords {
			kw = strings.ToLower(strings.TrimSpace(kw))
			if kw != "" {
				addDirectDomain(kw)
			}
		}
		directCIDRs = append(directCIDRs, cfg.Routing.DirectCIDRs...)
	}
	for _, s := range cfg.Routing.ProxyDomainSuffixes {
		s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), ".")
		if s != "" {
			proxyDomains = append(proxyDomains, "domain:"+s)
		}
	}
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
				proxyDomains = append(proxyDomains, "full:"+val)
			case "domain_suffix":
				proxyDomains = append(proxyDomains, "domain:"+strings.TrimPrefix(val, "."))
			case "ip_cidr":
				proxyCIDRs = append(proxyCIDRs, val)
			}
		case "direct":
			if cfg.StrictMode {
				continue
			}
			switch r.MatchType {
			case "domain":
				addDirectDomain("full:" + val)
			case "domain_suffix":
				addDirectDomain("domain:" + strings.TrimPrefix(val, "."))
			case "ip_cidr":
				directCIDRs = append(directCIDRs, val)
			}
		}
	}
	return
}

func buildXrayOutbound(spec engine.OutboundSpec) (map[string]any, error) {
	tag := spec.Tag
	if tag == "" {
		tag = tagProxy
	}
	switch spec.Protocol {
	case engine.ProtocolVLESSRealityTCP, engine.ProtocolVLESSRealityXHTTP, engine.ProtocolVLESS:
		if spec.VLESS == nil {
			return nil, fmt.Errorf("%w: missing vless spec", engine.ErrInvalidConfig)
		}
		user := map[string]any{
			"id":         spec.VLESS.UUID,
			"encryption": "none",
		}
		if spec.VLESS.Flow != "" {
			user["flow"] = spec.VLESS.Flow
		}
		stream, err := buildXrayStreamSettings(spec.TLS, spec.Transport)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{
						"address": spec.Server,
						"port":    int(spec.Port),
						"users":   []any{user},
					},
				},
			},
			"streamSettings": stream,
		}, nil

	case engine.ProtocolVMess:
		if spec.VMess == nil {
			return nil, fmt.Errorf("%w: missing vmess spec", engine.ErrInvalidConfig)
		}
		sec := spec.VMess.Security
		if sec == "" {
			sec = "auto"
		}
		stream, err := buildXrayStreamSettings(spec.TLS, spec.Transport)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "vmess",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{
						"address": spec.Server,
						"port":    int(spec.Port),
						"users": []any{
							map[string]any{
								"id":       spec.VMess.UUID,
								"security": sec,
							},
						},
					},
				},
			},
			"streamSettings": stream,
		}, nil

	case engine.ProtocolTrojan:
		if spec.Trojan == nil {
			return nil, fmt.Errorf("%w: missing trojan spec", engine.ErrInvalidConfig)
		}
		tlsSpec := spec.TLS
		if tlsSpec == nil {
			tlsSpec = &engine.TLSSpec{Enabled: true, ServerName: spec.Server}
		}
		stream, err := buildXrayStreamSettings(tlsSpec, spec.Transport)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "trojan",
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address":  spec.Server,
						"port":     int(spec.Port),
						"password": spec.Trojan.Password,
					},
				},
			},
			"streamSettings": stream,
		}, nil

	case engine.ProtocolShadowsocks:
		if spec.Shadowsocks == nil {
			return nil, fmt.Errorf("%w: missing shadowsocks spec", engine.ErrInvalidConfig)
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "shadowsocks",
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address":  spec.Server,
						"port":     int(spec.Port),
						"method":   spec.Shadowsocks.Method,
						"password": spec.Shadowsocks.Password,
					},
				},
			},
		}, nil

	case engine.ProtocolHysteria2:
		if spec.Hysteria2 == nil {
			return nil, fmt.Errorf("%w: missing hysteria2 spec", engine.ErrInvalidConfig)
		}
		hy := spec.Hysteria2
		sni := hy.ServerName
		if sni == "" && spec.TLS != nil {
			sni = spec.TLS.ServerName
		}
		if sni == "" {
			sni = spec.Server
		}
		alpn := hy.ALPN
		if len(alpn) == 0 && spec.TLS != nil && len(spec.TLS.ALPN) > 0 {
			alpn = spec.TLS.ALPN
		}
		if len(alpn) == 0 {
			alpn = []string{"h3"}
		}
		stream := map[string]any{
			"network": "hysteria",
			"hysteriaSettings": map[string]any{
				"version": 2,
				"auth":    hy.Password,
			},
			"security": "tls",
			"tlsSettings": map[string]any{
				"serverName": sni,
				"alpn":       alpn,
			},
		}
		finalmask := map[string]any{}
		if hy.ObfsType == "salamander" && hy.ObfsPassword != "" {
			finalmask["udp"] = []any{
				map[string]any{
					"type": "salamander",
					"settings": map[string]any{
						"password": hy.ObfsPassword,
					},
				},
			}
		}
		if hy.UpMbps > 0 || hy.DownMbps > 0 {
			qp := map[string]any{"congestion": "brutal"}
			if hy.UpMbps > 0 {
				qp["brutalUp"] = fmt.Sprintf("%d mbps", hy.UpMbps)
			}
			if hy.DownMbps > 0 {
				qp["brutalDown"] = fmt.Sprintf("%d mbps", hy.DownMbps)
			}
			finalmask["quicParams"] = qp
		}
		if len(finalmask) > 0 {
			stream["finalmask"] = finalmask
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "hysteria",
			"settings": map[string]any{
				"version": 2,
				"address": spec.Server,
				"port":    int(spec.Port),
			},
			"streamSettings": stream,
		}, nil

	case engine.ProtocolWireGuard:
		if spec.WireGuard == nil {
			return nil, fmt.Errorf("%w: missing wireguard spec", engine.ErrInvalidConfig)
		}
		wg := spec.WireGuard
		peer := map[string]any{
			"publicKey":  wg.PeerPublicKey,
			"endpoint":   net.JoinHostPort(spec.Server, strconv.Itoa(int(spec.Port))),
			"allowedIPs": []string{"0.0.0.0/0"},
		}
		if wg.PreSharedKey != "" {
			peer["preSharedKey"] = wg.PreSharedKey
		}
		settings := map[string]any{
			"secretKey": wg.PrivateKey,
			"address":   wg.LocalAddress,
			"peers":     []any{peer},
		}
		if len(wg.Reserved) > 0 {
			res := make([]int, len(wg.Reserved))
			for i, b := range wg.Reserved {
				res[i] = int(b)
			}
			settings["reserved"] = res
		}
		if wg.MTU > 0 {
			settings["mtu"] = wg.MTU
		}
		return map[string]any{
			"tag":      tag,
			"protocol": "wireguard",
			"settings": settings,
		}, nil

	case engine.ProtocolShadowTLSv3, engine.ProtocolAnyTLS:
		return nil, fmt.Errorf("%w: %s", engine.ErrUnsupportedProtocol, spec.Protocol)

	default:
		return nil, fmt.Errorf("%w: %s", engine.ErrUnsupportedProtocol, spec.Protocol)
	}
}

func buildXrayStreamSettings(tlsSpec *engine.TLSSpec, tr *engine.TransportSpec) (map[string]any, error) {
	stream := map[string]any{"network": "raw"}

	if tr != nil && tr.Type != "" && tr.Type != engine.TransportTCP && tr.Type != engine.TransportUDP {
		switch tr.Type {
		case engine.TransportWS:
			path := tr.Path
			if path == "" {
				path = "/"
			}
			ws := map[string]any{"path": path}
			if tr.Host != "" {
				ws["host"] = tr.Host
			}
			stream["network"] = "ws"
			stream["wsSettings"] = ws

		case engine.TransportGRPC:
			stream["network"] = "grpc"
			stream["grpcSettings"] = map[string]any{
				"serviceName": tr.ServiceName,
			}

		case engine.TransportHTTPUpgrade:
			path := tr.Path
			if path == "" {
				path = "/"
			}
			hu := map[string]any{"path": path}
			if tr.Host != "" {
				hu["host"] = tr.Host
			}
			stream["network"] = "httpupgrade"
			stream["httpupgradeSettings"] = hu

		case engine.TransportXHTTP, engine.TransportH2:
			path := tr.Path
			if path == "" {
				path = "/"
			}
			mode := tr.Mode
			if mode == "" {
				if tr.Type == engine.TransportH2 {
					mode = "stream-one"
				} else {
					mode = "auto"
				}
			}
			xh := map[string]any{
				"path": path,
				"mode": mode,
			}
			if tr.Host != "" {
				xh["host"] = tr.Host
			}
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = xh

		default:
			return nil, fmt.Errorf("%w: unsupported transport %q", engine.ErrInvalidConfig, tr.Type)
		}
	}

	if tlsSpec != nil && tlsSpec.Enabled {
		if tlsSpec.Reality != nil {
			fp := tlsSpec.Fingerprint
			if fp == "" {
				fp = "chrome"
			}
			rs := map[string]any{
				"serverName":  tlsSpec.ServerName,
				"fingerprint": fp,
				"publicKey":   tlsSpec.Reality.PublicKey,
				"shortId":     tlsSpec.Reality.ShortID,
			}
			if tlsSpec.Reality.SpiderX != "" {
				rs["spiderX"] = tlsSpec.Reality.SpiderX
			}
			stream["security"] = "reality"
			stream["realitySettings"] = rs
		} else {
			ts := map[string]any{}
			if tlsSpec.ServerName != "" {
				ts["serverName"] = tlsSpec.ServerName
			}
			if len(tlsSpec.ALPN) > 0 {
				ts["alpn"] = tlsSpec.ALPN
			}
			if tlsSpec.Fingerprint != "" {
				ts["fingerprint"] = tlsSpec.Fingerprint
			}
			stream["security"] = "tls"
			stream["tlsSettings"] = ts
		}
	} else {
		stream["security"] = "none"
	}

	return stream, nil
}

func verifyXraySanitized(raw []byte, allowLanProxy bool) error {
	var parsed struct {
		Log struct {
			Access string `json:"access"`
		} `json:"log"`
		API      any              `json:"api"`
		Reverse  any              `json:"reverse"`
		Inbounds []map[string]any `json:"inbounds"`
		FakeDNS  []map[string]any `json:"fakedns"`
		DNS      struct {
			Servers []any `json:"servers"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("%w: invalid generated xray json: %v", engine.ErrInvalidConfig, err)
	}
	if !allowLanProxy {
		if len(parsed.Inbounds) != 0 {
			return fmt.Errorf("%w: external inbounds are forbidden in xray config", engine.ErrInvalidConfig)
		}
	} else {
		if len(parsed.Inbounds) != 2 ||
			parsed.Inbounds[0]["tag"] != tagLanSocksIn || parsed.Inbounds[0]["protocol"] != "socks" ||
			parsed.Inbounds[1]["tag"] != tagLanHttpIn || parsed.Inbounds[1]["protocol"] != "http" {
			return fmt.Errorf("%w: unexpected LAN proxy inbounds in xray config", engine.ErrInvalidConfig)
		}
		for _, inb := range parsed.Inbounds {
			portVal, _ := inb["port"].(float64)
			if int(portVal) < engine.MinLANProxyPort || int(portVal) > engine.MaxLANProxyPort {
				return fmt.Errorf("%w: LAN proxy port out of bounds in xray config", engine.ErrInvalidConfig)
			}
		}
	}
	if parsed.API != nil || parsed.Reverse != nil {
		return fmt.Errorf("%w: api/reverse sections are forbidden in xray config", engine.ErrInvalidConfig)
	}
	if parsed.Log.Access != "none" {
		return fmt.Errorf("%w: access log must be disabled in xray config", engine.ErrInvalidConfig)
	}
	hasFakeIP := false
	for _, pool := range parsed.FakeDNS {
		if pool["ipPool"] == engine.DefaultFakeIPv4Range {
			hasFakeIP = true
		}
	}
	if !hasFakeIP {
		return fmt.Errorf("%w: FakeIP (%s) missing from xray config", engine.ErrInvalidConfig, engine.DefaultFakeIPv4Range)
	}
	for _, s := range parsed.DNS.Servers {
		if str, ok := s.(string); ok {
			lower := strings.ToLower(strings.TrimSpace(str))
			if lower == "1.1.1.1" || lower == "1.1.1.1:53" || lower == "udp://1.1.1.1:53" || lower == "tcp://1.1.1.1:53" {
				return fmt.Errorf("%w: plain 1.1.1.1:53 DNS forbidden in xray config", engine.ErrInvalidConfig)
			}
		}
	}
	return nil
}
