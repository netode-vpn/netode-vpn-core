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
	"unicode/utf8"

	"gopkg.in/yaml.v3"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
)

const maxImportedEndpoints = 64

var ErrImport = errors.New("SUBSCRIPTION_FORMAT_UNSUPPORTED")

type ImportedProfile struct {
	Endpoints []ImportedEndpoint `json:"endpoints"`
	Skipped   int                `json:"skipped"`
}

type ImportedEndpoint struct {
	Name     string         `json:"name"`
	Outbound map[string]any `json:"outbound"`
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var hostnamePattern = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var ssMethods = map[string]bool{
	"aes-128-gcm": true, "aes-192-gcm": true, "aes-256-gcm": true,
	"chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true, "2022-blake3-chacha20-poly1305": true,
}

// ParseImport projects supported endpoint fields into a new configuration.
// Source DNS, routes, plugins, dialer options and listeners cannot reach it.
func ParseImport(raw []byte) (ImportedProfile, error) {
	if len(raw) == 0 || len(raw) > fetch.MaxSubscriptionBytes {
		return ImportedProfile{}, ErrImport
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	if len(raw) == 0 || !utf8.Valid(raw) {
		return ImportedProfile{}, ErrImport
	}
	var sources []map[string]any
	switch {
	case raw[0] == '{':
		var top map[string]json.RawMessage
		if envelope.DecodeStrict(raw, &top) != nil || json.Unmarshal(top["outbounds"], &sources) != nil {
			return ImportedProfile{}, ErrImport
		}
	case bytes.Contains(raw, []byte("proxies:")):
		var err error
		sources, err = parseClash(raw)
		if err != nil {
			return ImportedProfile{}, err
		}
	default:
		lines := subscriptionLines(raw)
		if len(lines) > maxImportedEndpoints {
			return ImportedProfile{}, ErrImport
		}
		for _, line := range lines {
			sources = append(sources, endpointFromURI(line))
		}
	}
	if len(sources) < 1 || len(sources) > maxImportedEndpoints {
		return ImportedProfile{}, ErrImport
	}
	var result ImportedProfile
	for _, source := range sources {
		entry, ok := sanitizeEndpoint(source)
		if !ok {
			result.Skipped++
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

func ComposeImport(raw []byte, index int) (string, error) {
	outbound, err := ImportOutbound(raw, index)
	if err != nil {
		return "", err
	}
	config, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{"servers": []any{
			map[string]any{"type": "udp", "tag": "bootstrap-dns", "server": "1.1.1.1"},
		}},
		"inbounds": []any{map[string]any{
			"type": "tun", "tag": "tun-in", "address": []string{"100.96.0.1/30"},
			"mtu": 1400, "auto_route": true, "strict_route": true, "stack": "gvisor",
		}},
		"outbounds": []any{outbound},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"ip_version": 6, "action": "reject"},
				map[string]any{"ip_cidr": []string{"198.18.0.0/15"}, "action": "reject"},
			},
			"final": "proxy", "auto_detect_interface": true, "default_domain_resolver": "bootstrap-dns",
		},
	})
	return string(config), err
}

func stringValue(values map[string]any, key string) string {
	value, _ := values[key].(string)
	return value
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
	case string:
		port, _ := strconv.ParseUint(n, 10, 16)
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

func sanitizeEndpoint(in map[string]any) (ImportedEndpoint, bool) {
	kind, server, port := stringValue(in, "type"), stringValue(in, "server"), portValue(in["server_port"])
	if !serverValid(server) || port == 0 || in["detour"] != nil || in["plugin"] != nil {
		return ImportedEndpoint{}, false
	}
	if transport, exists := in["transport"]; exists && transport != nil {
		return ImportedEndpoint{}, false
	}
	out := map[string]any{"type": kind, "tag": "proxy", "server": server, "server_port": port}
	name := strings.TrimSpace(stringValue(in, "tag"))
	if !profile.ValidLabel(name, 80, false) {
		name = server
	}
	switch kind {
	case "vless", "vmess", "tuic":
		uuid := stringValue(in, "uuid")
		if !uuidPattern.MatchString(uuid) {
			return ImportedEndpoint{}, false
		}
		out["uuid"] = uuid
	}
	switch kind {
	case "vless":
		flow := stringValue(in, "flow")
		if flow != "" && flow != "xtls-rprx-vision" {
			return ImportedEndpoint{}, false
		}
		out["flow"] = flow
	case "vmess":
		security := stringValue(in, "security")
		switch security {
		case "", "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero":
		default:
			return ImportedEndpoint{}, false
		}
		if aid := in["alter_id"]; aid != nil && aid != 0 && aid != float64(0) && aid != "0" {
			return ImportedEndpoint{}, false
		}
		if security == "" {
			security = "auto"
		}
		out["security"] = security
	case "shadowsocks", "trojan", "hysteria2", "tuic":
		password := stringValue(in, "password")
		if password == "" || len(password) > 512 {
			return ImportedEndpoint{}, false
		}
		out["password"] = password
		if kind == "shadowsocks" {
			method := stringValue(in, "method")
			if !ssMethods[method] {
				return ImportedEndpoint{}, false
			}
			out["method"] = method
		}
		if kind == "hysteria2" && in["obfs"] != nil {
			obfs, ok := in["obfs"].(map[string]any)
			password := stringValue(obfs, "password")
			if !ok || stringValue(obfs, "type") != "salamander" || len(password) == 0 || len(password) > 512 {
				return ImportedEndpoint{}, false
			}
			out["obfs"] = map[string]any{"type": "salamander", "password": password}
		}
	default:
		return ImportedEndpoint{}, false
	}
	tls, valid := sanitizeTLS(in["tls"], kind)
	if !valid {
		return ImportedEndpoint{}, false
	}
	if tls != nil {
		out["tls"] = tls
	}
	if (kind == "trojan" || kind == "hysteria2" || kind == "tuic" || out["flow"] == "xtls-rprx-vision") && tls == nil {
		return ImportedEndpoint{}, false
	}
	return ImportedEndpoint{Name: name, Outbound: out}, true
}

var shortIDPattern = regexp.MustCompile(`^(?:[0-9a-fA-F]{2}){0,8}$`)

func sanitizeTLS(raw any, kind string) (map[string]any, bool) {
	if raw == nil {
		return nil, true
	}
	in, ok := raw.(map[string]any)
	if !ok || in["insecure"] == true {
		return nil, false
	}
	if in["enabled"] != true {
		return nil, in["enabled"] == nil || in["enabled"] == false
	}
	if kind == "shadowsocks" || in["certificate"] != nil || in["certificate_path"] != nil ||
		in["certificate_public_key_sha256"] != nil || in["client_certificate"] != nil ||
		in["client_certificate_path"] != nil || in["client_key"] != nil || in["client_key_path"] != nil {
		return nil, false
	}
	tls := map[string]any{"enabled": true}
	if name := stringValue(in, "server_name"); name != "" {
		if !serverValid(name) {
			return nil, false
		}
		tls["server_name"] = name
	}
	if reality, ok := in["reality"].(map[string]any); ok && reality["enabled"] == true {
		key, sid := stringValue(reality, "public_key"), stringValue(reality, "short_id")
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(key)
		if kind != "vless" || tls["server_name"] == nil || err != nil || len(decoded) != 32 || !shortIDPattern.MatchString(sid) {
			return nil, false
		}
		tls["reality"] = map[string]any{"enabled": true, "public_key": key, "short_id": sid}
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
	}
	return tls, true
}

func endpointFromURI(line string) map[string]any {
	if len(line) > 8192 {
		return nil
	}
	if encoded, ok := strings.CutPrefix(line, "vmess://"); ok {
		var vm map[string]any
		if envelope.DecodeStrict(decodeBase64(encoded), &vm) != nil ||
			(vm["net"] != "tcp" && vm["net"] != nil) || (vm["type"] != "none" && vm["type"] != "" && vm["type"] != nil) {
			return nil
		}
		out := map[string]any{"type": "vmess", "tag": vm["ps"], "server": vm["add"], "server_port": vm["port"],
			"uuid": vm["id"], "alter_id": vm["aid"], "security": vm["scy"]}
		if vm["tls"] == "tls" {
			out["tls"] = map[string]any{"enabled": true, "server_name": vm["sni"]}
		}
		return out
	}
	u, err := url.Parse(line)
	if err != nil {
		return nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || u.Path != "" && u.Path != "/" {
		return nil
	}
	for _, values := range q {
		if len(values) != 1 {
			return nil
		}
	}
	kind, host, port := u.Scheme, u.Hostname(), u.Port()
	var user, secret string
	if u.User != nil {
		user = u.User.Username()
		secret, _ = u.User.Password()
	}
	out := map[string]any{"type": kind, "tag": u.Fragment, "server": host, "server_port": port}
	switch kind {
	case "ss":
		if q.Has("plugin") {
			return nil
		}
		out["type"] = "shadowsocks"
		if u.User == nil {
			credentials, endpoint, ok := strings.Cut(string(decodeBase64(u.Host)), "@")
			if !ok {
				return nil
			}
			out["server"], out["server_port"], err = net.SplitHostPort(endpoint)
			if err != nil {
				return nil
			}
			user, secret, _ = strings.Cut(credentials, ":")
		} else if secret == "" {
			user, secret, _ = strings.Cut(string(decodeBase64(user)), ":")
		}
		out["method"], out["password"] = user, secret
		return out
	case "vless":
		if (q.Get("type") != "" && q.Get("type") != "tcp" && q.Get("type") != "raw") ||
			(q.Get("encryption") != "" && q.Get("encryption") != "none") ||
			(q.Get("headerType") != "" && q.Get("headerType") != "none") || secret != "" {
			return nil
		}
		out["uuid"], out["flow"] = user, q.Get("flow")
	case "trojan", "hysteria2":
		if secret != "" {
			user += ":" + secret
		}
		out["password"] = user
		if kind == "hysteria2" && q.Get("obfs") != "" {
			out["obfs"] = map[string]any{"type": q.Get("obfs"), "password": q.Get("obfs-password")}
		}
	case "tuic":
		out["uuid"], out["password"] = user, secret
	default:
		return nil
	}
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" || q.Get("insecure") == "true" ||
		(kind == "trojan" && q.Get("type") != "" && q.Get("type") != "tcp") {
		return nil
	}
	switch security := q.Get("security"); security {
	case "", "none", "tls", "reality":
		if security == "tls" || security == "reality" || kind != "vless" {
			tls := map[string]any{"enabled": true, "server_name": q.Get("sni")}
			if security == "reality" {
				tls["reality"] = map[string]any{"enabled": true, "public_key": q.Get("pbk"), "short_id": q.Get("sid")}
			}
			out["tls"] = tls
		}
	default:
		return nil
	}
	return out
}

func parseClash(raw []byte) ([]map[string]any, error) {
	var doc, trailing yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&doc) != nil || decoder.Decode(&trailing) != io.EOF || len(doc.Content) != 1 {
		return nil, ErrImport
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || !safeYAML(root, 0) {
		return nil, ErrImport
	}
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value != "proxies" {
			continue
		}
		proxies := root.Content[i+1]
		if proxies.Kind != yaml.SequenceNode || len(proxies.Content) > maxImportedEndpoints {
			return nil, ErrImport
		}
		var out []map[string]any
		for _, entry := range proxies.Content {
			var fields map[string]any
			if entry.Kind != yaml.MappingNode || entry.Decode(&fields) != nil {
				out = append(out, nil)
				continue
			}
			out = append(out, clashEndpoint(fields))
		}
		return out, nil
	}
	return nil, ErrImport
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
	kind, network := stringValue(fields, "type"), stringValue(fields, "network")
	if fields["skip-cert-verify"] == true || fields["dialer-proxy"] != nil || network != "" && network != "tcp" {
		return nil
	}
	if kind == "ss" {
		kind = "shadowsocks"
	}
	out := map[string]any{"type": kind, "tag": fields["name"], "server": fields["server"], "server_port": fields["port"],
		"uuid": fields["uuid"], "flow": fields["flow"], "security": fields["cipher"], "alter_id": fields["alterId"],
		"method": fields["cipher"], "password": fields["password"], "plugin": fields["plugin"]}
	if fields["tls"] == true || kind == "trojan" || kind == "hysteria2" || kind == "tuic" {
		name := stringValue(fields, "servername")
		if name == "" {
			name = stringValue(fields, "sni")
		}
		tls := map[string]any{"enabled": true, "server_name": name}
		if reality, ok := fields["reality-opts"].(map[string]any); ok {
			tls["reality"] = map[string]any{"enabled": true, "public_key": reality["public-key"], "short_id": reality["short-id"]}
		}
		out["tls"] = tls
	}
	if kind == "hysteria2" && fields["obfs"] != nil {
		out["obfs"] = map[string]any{"type": fields["obfs"], "password": fields["obfs-password"]}
	}
	return out
}
