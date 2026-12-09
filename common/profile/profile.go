// Package profile composes a restricted laboratory profile into a TUN-only
// engine configuration. Production signed profiles use a separate trust flow.
package profile

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

const MaxProfileBytes = 4096

type LabProfile struct {
	Server     string  `json:"server"`
	Port       uint16  `json:"port"`
	UUID       string  `json:"uuid"`
	ServerName string  `json:"server_name"`
	PublicKey  string  `json:"public_key"`
	ShortID    string  `json:"short_id"`
	Flow       *string `json:"flow,omitempty"`
}

// ComposeLab accepts only a VLESS/Reality endpoint description. Arbitrary
// inbounds, API sections, rule-set URLs and engine configuration cannot enter.
func ComposeLab(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > MaxProfileBytes {
		return "", errors.New("invalid lab profile size")
	}
	// Only flat objects with these exact fields are accepted. Walking tokens
	// rejects repeated keys, including escape-equivalent spellings.
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return "", errors.New("lab profile must be an object")
	}
	allowed := map[string]bool{"server": true, "port": true, "uuid": true, "server_name": true, "public_key": true, "short_id": true, "flow": true}
	seen := make(map[string]bool)
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		if err != nil || !ok || !allowed[key] || seen[key] {
			return "", errors.New("invalid lab profile members")
		}
		seen[key] = true
		value, err := d.Token()
		if err != nil || value == nil {
			return "", errors.New("invalid lab profile value")
		}
		if _, nested := value.(json.Delim); nested {
			return "", errors.New("nested lab profile value")
		}
	}
	if _, err := d.Token(); err != nil {
		return "", errors.New("missing lab profile members")
	}
	for _, name := range []string{"server", "port", "uuid", "server_name", "public_key", "short_id"} {
		if !seen[name] {
			return "", errors.New("missing lab profile members")
		}
	}
	if _, err := d.Token(); err != io.EOF {
		return "", errors.New("trailing lab profile data")
	}
	var p LabProfile
	if err := json.Unmarshal(raw, &p); err != nil || p.Port == 0 || net.ParseIP(p.Server).To4() == nil || !validHost(p.ServerName) {
		return "", errors.New("invalid lab endpoint")
	}
	compactUUID := strings.ReplaceAll(p.UUID, "-", "")
	if len(p.UUID) != 36 || p.UUID[8] != '-' || p.UUID[13] != '-' || p.UUID[18] != '-' || p.UUID[23] != '-' || len(compactUUID) != 32 {
		return "", errors.New("invalid VLESS UUID")
	}
	if _, err := hex.DecodeString(compactUUID); err != nil {
		return "", errors.New("invalid VLESS UUID")
	}
	publicKey, keyErr := base64.RawURLEncoding.Strict().DecodeString(p.PublicKey)
	if keyErr != nil || len(publicKey) != 32 || len(p.PublicKey) != 43 {
		return "", errors.New("invalid Reality public key")
	}
	if len(p.ShortID) > 16 || len(p.ShortID)%2 != 0 {
		return "", errors.New("invalid Reality short ID")
	}
	if _, err := hex.DecodeString(p.ShortID); err != nil {
		return "", errors.New("invalid Reality short ID")
	}
	flow := "xtls-rprx-vision"
	if p.Flow != nil {
		flow = *p.Flow
	}
	if flow != "" && flow != "xtls-rprx-vision" {
		return "", errors.New("unsupported VLESS flow")
	}
	config := map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{map[string]any{
			"type": "tun", "tag": "tun-in", "address": []string{"100.96.0.1/30"},
			"mtu": 1400, "auto_route": true, "strict_route": true, "stack": "gvisor",
		}},
		"outbounds": []any{map[string]any{
			"type": "vless", "tag": "proxy", "server": p.Server, "server_port": p.Port,
			"uuid": p.UUID, "flow": flow,
			"tls": map[string]any{
				"enabled": true, "server_name": p.ServerName,
				"utls":    map[string]any{"enabled": true, "fingerprint": "chrome"},
				"reality": map[string]any{"enabled": true, "public_key": p.PublicKey, "short_id": p.ShortID},
			},
		}},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"ip_version": 6, "action": "reject"},
				map[string]any{"ip_cidr": []string{"198.18.0.0/15"}, "action": "reject"},
			},
			"final": "proxy", "auto_detect_interface": true,
		},
	}
	data, err := json.Marshal(config)
	return string(data), err
}

func validHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) == 0 || len(host) > 253 || strings.ContainsAny(host, "/\\:@?# \r\n\t") {
		return false
	}
	if _, err := strconv.Atoi(host); err == nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
