package routing

import "encoding/json"

const domainResolver = "netode-dns-vpn"
const fakeResolver = "netode-dns-fakeip"
const fakeIPv4 = "198.18.0.0/15"

type domainSet struct {
	exact    []string
	suffixes []string
}

func (set domainSet) empty() bool { return len(set.exact) == 0 && len(set.suffixes) == 0 }

// Each returned group has a single matcher. This also preserves OR semantics
// for the actions that are explicitly constrained by DNS query type.
func (set domainSet) where(fields map[string]any) []map[string]any {
	var result []map[string]any
	for _, group := range []struct {
		key   string
		names []string
	}{{"domain", set.exact}, {"domain_suffix", set.suffixes}} {
		if len(group.names) == 0 {
			continue
		}
		rule := make(map[string]any, len(fields)+1)
		for key, value := range fields {
			rule[key] = value
		}
		rule[group.key] = group.names
		result = append(result, rule)
	}
	return result
}

type domainRules struct{ vpn, direct domainSet }

func (rules *domainRules) add(rule DestinationRule) {
	set := &rules.vpn
	if rule.Action == Direct {
		set = &rules.direct
	}
	if rule.Kind == Domain {
		set.exact = append(set.exact, rule.Value)
	} else {
		set.suffixes = append(set.suffixes, rule.Value)
	}
}

func (rules domainRules) empty() bool { return rules.vpn.empty() && rules.direct.empty() }

func applyDomainRules(root map[string]json.RawMessage, existing []json.RawMessage, rules domainRules, vpn4 []string) ([]json.RawMessage, error) {
	// Retain the profile's bootstrap transport for the node hostname.
	dns := make(map[string]json.RawMessage)
	var servers []json.RawMessage
	hasVPNResolver := false
	hasFakeResolver := false
	if raw := root["dns"]; raw != nil {
		if json.Unmarshal(raw, &dns) != nil || json.Unmarshal(dns["servers"], &servers) != nil || len(servers) == 0 {
			return nil, ErrTunnelRouting
		}
		for _, s := range servers {
			var meta struct {
				Tag string `json:"tag"`
			}
			if json.Unmarshal(s, &meta) == nil {
				if meta.Tag == domainResolver {
					hasVPNResolver = true
				}
				if meta.Tag == fakeResolver {
					hasFakeResolver = true
				}
			}
		}
	}
	if !hasVPNResolver {
		servers = append(servers,
			json.RawMessage(`{"type":"https","tag":"`+domainResolver+`","server":"1.1.1.1","path":"/dns-query","detour":"proxy","tls":{"enabled":true,"server_name":"cloudflare-dns.com"}}`),
		)
	}
	if !rules.empty() {
		if !hasFakeResolver {
			servers = append(servers, json.RawMessage(`{"type":"fakeip","tag":"`+fakeResolver+`","inet4_range":"`+fakeIPv4+`"}`))
		}
		names := domainSet{
			exact:    append(append([]string(nil), rules.vpn.exact...), rules.direct.exact...),
			suffixes: append(append([]string(nil), rules.vpn.suffixes...), rules.direct.suffixes...),
		}
		dnsRules := names.where(map[string]any{"query_type": []string{"A"}, "action": "route", "server": fakeResolver, "rewrite_ttl": 60})
		// For these names, only A carries the association. Suppress address hints
		// that could let clients skip it, while preserving unrelated query types.
		dnsRules = append(dnsRules, names.where(map[string]any{
			"query_type": []string{"AAAA", "HTTPS", "SVCB", "ANY"}, "action": "predefined", "rcode": "NOERROR",
		})...)
		dns["rules"], _ = json.Marshal(dnsRules)
		const expectedExperimental = `{"cache_file":{"enabled":true,"path":"netode-destination-fakeip-v1.db","store_fakeip":true}}`
		if root["experimental"] != nil && string(root["experimental"]) != expectedExperimental {
			return nil, ErrTunnelRouting
		}
		root["experimental"] = json.RawMessage(expectedExperimental)
	} else {
		// In strict mode (no domain rules), strip any non-bootstrap fakeip rules if present.
		delete(dns, "rules")
		if hasFakeResolver {
			filtered := make([]json.RawMessage, 0, len(servers))
			for _, s := range servers {
				var meta struct {
					Tag string `json:"tag"`
				}
				if json.Unmarshal(s, &meta) == nil && meta.Tag == fakeResolver {
					continue
				}
				filtered = append(filtered, s)
			}
			servers = filtered
		}
		delete(root, "experimental")
	}
	dns["servers"], _ = json.Marshal(servers)
	dns["final"] = json.RawMessage(`"` + domainResolver + `"`)
	dns["reverse_mapping"] = json.RawMessage("false")
	root["dns"], _ = json.Marshal(dns)

	// No sniff-based or real-IP reverse mapping participates in domain routing.
	// FakeIP recovery happens before these rules are evaluated.
	route := []map[string]any{
		{"port": []int{53}, "action": "hijack-dns"},
		{"port": []int{853}, "action": "route", "outbound": "proxy"},
	}
	route = append(route, rules.vpn.where(map[string]any{"action": "route", "outbound": "proxy"})...)
	if !rules.direct.empty() {
		route = append(route, rules.direct.where(map[string]any{
			"action": "resolve", "server": domainResolver, "strategy": "ipv4_only",
		})...)
		route = append(route, map[string]any{"ip_cidr": []string{fakeIPv4, "fc00::/18"}, "action": "reject"})
		if len(vpn4) != 0 {
			route = append(route, map[string]any{"ip_cidr": vpn4, "action": "route", "outbound": "proxy"})
		}
		route = append(route, rules.direct.where(map[string]any{"action": "route", "outbound": directOutbound})...)
	}
	return append(existing, encodeRules(route)...), nil
}
