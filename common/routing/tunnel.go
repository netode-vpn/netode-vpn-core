package routing

import (
	"encoding/json"
	"errors"
	"net/netip"
)

var ErrTunnelRouting = errors.New("invalid tunnel routing configuration")

const (
	directOutbound     = "local-ip-direct"
	lanProxyInboundTag = "lan-proxy-in"
	minLANProxyPort    = 1024
	maxLANProxyPort    = 65535
)

// LanProxyOptions configures an opt-in LAN mixed (HTTP + SOCKS5) inbound on sing-box.
type LanProxyOptions struct {
	Enabled bool
	Port    int
}

// ApplyDestinationRules decorates a locally generated tunnel configuration. IPv6 uses
// explicit direct exceptions only because the current proxy profiles reject it.
func ApplyDestinationRules(config string, rules []DestinationRule, strict bool) (string, error) {
	return ApplyDestinationRulesWithPreset(config, rules, strict, CloudPreset{})
}

// ApplyDestinationRulesWithPreset keeps the user rule limit independent from
// the signed list. Explicit VPN matches are emitted before direct matches.
func ApplyDestinationRulesWithPreset(config string, rules []DestinationRule, strict bool, preset CloudPreset) (string, error) {
	return applyTunnelRules(config, rules, strict, preset, false, nil, LanProxyOptions{})
}

// ApplyTunnelDNS also intercepts client DNS when no domain rules are active.
func ApplyTunnelDNS(config string, rules []DestinationRule, strict bool, preset CloudPreset) (string, error) {
	return ApplyTunnelNetwork(config, rules, strict, preset, nil)
}

var privateLAN = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// ApplyTunnelNetwork allows only the on-link prefixes supplied by the device.
func ApplyTunnelNetwork(config string, rules []DestinationRule, strict bool, preset CloudPreset, lan []string) (string, error) {
	return ApplyTunnelNetworkWithLanProxy(config, rules, strict, preset, lan, LanProxyOptions{})
}

// ApplyTunnelNetworkWithLanProxy configures protected DNS, custom/preset routing rules,
// optional outbound LAN bypass prefixes, and an opt-in LAN mixed proxy inbound guarded by
// strict RFC1918 source ACL and anti-SSRF destination blocks.
func ApplyTunnelNetworkWithLanProxy(config string, rules []DestinationRule, strict bool, preset CloudPreset, lan []string, lanProxy LanProxyOptions) (string, error) {
	if strict {
		lan = nil
	}
	if lanProxy.Enabled && (lanProxy.Port < minLANProxyPort || lanProxy.Port > maxLANProxyPort) {
		return "", ErrTunnelRouting
	}
	for _, cidr := range lan {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix != prefix.Masked() {
			return "", ErrTunnelRouting
		}
		allowed := false
		for _, private := range privateLAN {
			allowed = allowed || (prefix.Bits() >= private.Bits() && private.Contains(prefix.Addr()))
		}
		if !allowed {
			return "", ErrTunnelRouting
		}
	}
	return applyTunnelRules(config, rules, strict, preset, true, lan, lanProxy)
}

func applyTunnelRules(config string, rules []DestinationRule, strict bool, preset CloudPreset, interceptDNS bool, lan []string, lanProxy LanProxyOptions) (string, error) {
	if len(rules) > 256 {
		return "", ErrInvalidDestinationRule
	}
	if lanProxy.Enabled && (lanProxy.Port < minLANProxyPort || lanProxy.Port > maxLANProxyPort) {
		return "", ErrTunnelRouting
	}
	var vpn4, vpn6, direct4, direct6 []string
	var domains domainRules
	for _, item := range rules {
		rule, err := normalize(item)
		if err != nil {
			return "", err
		}
		if rule.Kind != IP {
			if !strict {
				domains.add(rule)
			}
			continue
		}
		prefix, _ := canonicalPrefix(rule.Value)
		vpn, direct := &vpn6, &direct6
		if prefix.Addr().Is4() {
			vpn, direct = &vpn4, &direct4
		}
		switch rule.Action {
		case VPN:
			*vpn = append(*vpn, prefix.String())
		case Direct:
			if !strict {
				*direct = append(*direct, prefix.String())
			}
		}
	}
	if !strict {
		for _, rule := range preset.Rules {
			domains.add(DestinationRule{Kind: rule.Kind, Value: rule.Value, Action: Direct})
		}
	}
	if !interceptDNS && len(direct4) == 0 && len(direct6) == 0 && domains.empty() && !lanProxy.Enabled {
		return config, nil
	}
	var root map[string]json.RawMessage
	var route map[string]json.RawMessage
	var savedRules, outbounds []json.RawMessage
	if json.Unmarshal([]byte(config), &root) != nil ||
		json.Unmarshal(root["route"], &route) != nil ||
		string(route["final"]) != `"proxy"` || string(route["auto_detect_interface"]) != "true" ||
		json.Unmarshal(route["rules"], &savedRules) != nil || savedRules == nil ||
		json.Unmarshal(root["outbounds"], &outbounds) != nil || len(outbounds) < 1 {
		return "", ErrTunnelRouting
	}
	var proxy struct{ Tag string }
	if json.Unmarshal(outbounds[0], &proxy) != nil || proxy.Tag != "proxy" {
		return "", ErrTunnelRouting
	}
	if strict && len(outbounds) > 1 {
		filtered := make([]json.RawMessage, 0, len(outbounds))
		for _, rawOB := range outbounds {
			var ob struct {
				Type string `json:"type"`
				Tag  string `json:"tag"`
			}
			if json.Unmarshal(rawOB, &ob) == nil && ob.Type == "direct" {
				continue
			}
			filtered = append(filtered, rawOB)
		}
		outbounds = filtered
		filteredRules := make([]json.RawMessage, 0, len(savedRules))
		for _, rawRule := range savedRules {
			var r struct {
				Outbound string `json:"outbound"`
			}
			if json.Unmarshal(rawRule, &r) == nil && (r.Outbound == "direct" || r.Outbound == directOutbound || r.Outbound == "local-network") {
				continue
			}
			filteredRules = append(filteredRules, rawRule)
		}
		savedRules = filteredRules
	}

	if len(direct6) != 0 {
		if err := addIPv6TunAddress(root); err != nil {
			return "", err
		}
		savedRules = addIPv6Exceptions(savedRules, vpn6, direct6)
		if savedRules == nil {
			return "", ErrTunnelRouting
		}
	}
	if interceptDNS || !domains.empty() {
		var err error
		savedRules, err = applyDomainRules(root, savedRules, domains, vpn4)
		if err != nil {
			return "", err
		}
	}
	if len(direct4) != 0 || len(lan) != 0 {
		rulesJSON := []map[string]any{
			// Keep ordinary DNS and DoT/DoQ on the current VPN path.
			{"port": []int{53, 853}, "action": "route", "outbound": "proxy"},
			{"ip_cidr": []string{"198.18.0.0/15"}, "action": "route", "outbound": "proxy"},
		}
		if len(vpn4) != 0 {
			rulesJSON = append(rulesJSON, map[string]any{"ip_cidr": vpn4, "action": "route", "outbound": "proxy"})
		}
		if len(direct4) != 0 {
			rulesJSON = append(rulesJSON, map[string]any{"ip_cidr": direct4, "action": "route", "outbound": directOutbound})
		}
		if len(lan) != 0 {
			rulesJSON = append(rulesJSON, map[string]any{"ip_cidr": lan, "network": []string{"tcp", "udp"},
				"action": "route", "outbound": "local-network", "udp_connect": true})
			outbounds = append(outbounds, encodeRules([]map[string]any{
				{"type": "direct", "tag": "local-network", "lan_only": true},
			})...)
		}
		savedRules = append(savedRules, encodeRules(rulesJSON)...)
	}
	if len(direct4) != 0 || len(direct6) != 0 || !domains.direct.empty() {
		direct := map[string]any{"type": "direct", "tag": directOutbound}
		if !domains.direct.empty() {
			direct["domain_resolver"] = map[string]string{"server": domainResolver, "strategy": "ipv4_only"}
		}
		outbounds = append(outbounds, encodeRules([]map[string]any{direct})...)
	}
	if lanProxy.Enabled {
		if err := addLanProxyInbound(root, lanProxy.Port); err != nil {
			return "", err
		}
		savedRules = append(encodeRules(lanProxyACLRules(len(lan) > 0 && !strict)), savedRules...)
	}
	var err error
	if route["rules"], err = json.Marshal(savedRules); err != nil {
		return "", err
	}
	if root["route"], err = json.Marshal(route); err != nil {
		return "", err
	}
	if root["outbounds"], err = json.Marshal(outbounds); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(root)
	return string(encoded), err
}

func addLanProxyInbound(config map[string]json.RawMessage, port int) error {
	var inbounds []map[string]json.RawMessage
	if json.Unmarshal(config["inbounds"], &inbounds) != nil || len(inbounds) != 1 || string(inbounds[0]["type"]) != `"tun"` {
		return ErrTunnelRouting
	}
	mixedRaw, err := json.Marshal(map[string]any{
		"type":        "mixed",
		"tag":         lanProxyInboundTag,
		"listen":      "0.0.0.0",
		"listen_port": port,
		"reuse_addr":  true,
	})
	if err != nil {
		return err
	}
	var mixedObj map[string]json.RawMessage
	if err := json.Unmarshal(mixedRaw, &mixedObj); err != nil {
		return err
	}
	inbounds = append(inbounds, mixedObj)
	config["inbounds"], err = json.Marshal(inbounds)
	return err
}

func lanProxyACLRules(allowLanDestinations bool) []map[string]any {
	rules := []map[string]any{
		// Reject any client outside RFC1918/loopback so mobile/public interfaces can never expose an open proxy.
		{
			"type": "logical",
			"mode": "and",
			"rules": []map[string]any{
				{"inbound": []string{lanProxyInboundTag}},
				{"source_ip_cidr": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"}, "invert": true},
			},
			"action": "reject",
		},
		// Block anti-SSRF targets (phone localhost, link-local, TUN CGNAT, unspecified).
		{
			"inbound": []string{lanProxyInboundTag},
			"ip_cidr": []string{"127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "::1/128", "fe80::/10"},
			"action":  "reject",
		},
	}
	if !allowLanDestinations {
		rules = append(rules, map[string]any{
			"inbound": []string{lanProxyInboundTag},
			"ip_cidr": []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
			"action":  "reject",
		})
	}
	return rules
}

func encodeRules(items []map[string]any) []json.RawMessage {
	result := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		// Every value in these rules is a string, integer, or slice of them.
		raw, _ := json.Marshal(item)
		result = append(result, raw)
	}
	return result
}

func addIPv6Exceptions(existing []json.RawMessage, vpn, direct []string) []json.RawMessage {
	for i, raw := range existing {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || len(fields) != 2 ||
			string(fields["ip_version"]) != "6" || string(fields["action"]) != `"reject"` {
			continue
		}
		items := []map[string]any{
			{"ip_version": 6, "port": []int{53, 853}, "action": "reject"},
			{"ip_cidr": []string{"::/127", "::ffff:0:0/96", "fe80::/10", "ff00::/8", "fc00::/18"}, "action": "reject"},
		}
		if len(vpn) != 0 {
			items = append(items, map[string]any{"ip_cidr": vpn, "action": "reject"})
		}
		items = append(items, map[string]any{"ip_cidr": direct, "action": "route", "outbound": directOutbound})
		result := append(append([]json.RawMessage(nil), existing[:i]...), encodeRules(items)...)
		return append(result, existing[i:]...)
	}
	return nil
}

func addIPv6TunAddress(config map[string]json.RawMessage) error {
	var inbounds []map[string]json.RawMessage
	if json.Unmarshal(config["inbounds"], &inbounds) != nil || len(inbounds) != 1 || string(inbounds[0]["type"]) != `"tun"` {
		return ErrTunnelRouting
	}
	var addresses []string
	if json.Unmarshal(inbounds[0]["address"], &addresses) != nil || len(addresses) == 0 {
		return ErrTunnelRouting
	}
	for _, address := range addresses {
		parsed, err := netip.ParsePrefix(address)
		if err != nil {
			return ErrTunnelRouting
		}
		if parsed.Addr().Is6() {
			return nil
		}
	}
	inbounds[0]["address"], _ = json.Marshal(append(addresses, "fd00:6e65:746f::1/126"))
	var err error
	config["inbounds"], err = json.Marshal(inbounds)
	return err
}
