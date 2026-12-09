package profile

import (
	"encoding/json"
	"errors"
	"net/netip"
	"netode.local/netcore/common/envelope"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var ErrBundle = errors.New("invalid or unsupported neutral profile")

type Endpoint struct {
	ID       string  `json:"id"`
	Protocol string  `json:"protocol"`
	Server   string  `json:"server"`
	Port     uint16  `json:"port"`
	VLESS    VLESS   `json:"vless"`
	TLS      Reality `json:"tls"`
	Host     *Host   `json:"host,omitempty"`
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
	Mode       string `json:"mode"`
	ServerName string `json:"server_name"`
	PublicKey  string `json:"public_key"`
	ShortID    string `json:"short_id"`
}
type Bundle struct {
	V                int        `json:"v"`
	RefreshAfter     int64      `json:"refresh_after"`
	OfflineUntil     int64      `json:"offline_until"`
	EntitlementUntil int64      `json:"entitlement_until"`
	Endpoints        []Endpoint `json:"endpoints"`
}

func DecodeBundle(object envelope.Object) (Bundle, error) {
	raw := object.Data()
	var b Bundle
	if envelope.DecodeStrict(raw, &b) != nil || envelope.ExactMembers(raw, "v", "refresh_after", "offline_until", "entitlement_until", "endpoints") != nil || (b.V != 1 && b.V != 2) || len(b.Endpoints) < 1 || len(b.Endpoints) > 32 || b.RefreshAfter < object.IssuedAt().Unix() || b.RefreshAfter > object.ExpiresAt().Unix() || b.OfflineUntil < object.ExpiresAt().Unix() || b.OfflineUntil > b.EntitlementUntil || b.EntitlementUntil <= object.IssuedAt().Unix() || b.EntitlementUntil > 253402300799 {
		return Bundle{}, ErrBundle
	}
	var fields struct {
		Endpoints []json.RawMessage `json:"endpoints"`
	}
	_ = json.Unmarshal(raw, &fields)
	seen := map[string]bool{}
	hosts := map[string]Host{}
	for i, e := range b.Endpoints {
		members := []string{"id", "protocol", "server", "port", "vless", "tls"}
		if b.V == 2 {
			members = append(members, "host")
		}
		if envelope.ExactMembers(fields.Endpoints[i], members...) != nil || !ValidID(e.ID) || seen[e.ID] {
			return Bundle{}, ErrBundle
		}
		for _, c := range e.ID {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return Bundle{}, ErrBundle
			}
		}
		seen[e.ID] = true
		var parts map[string]json.RawMessage
		_ = json.Unmarshal(fields.Endpoints[i], &parts)
		if b.V == 2 {
			if e.Host == nil || !e.Host.Validate() || envelope.ExactMembers(parts["host"], "id", "name", "country", "city") != nil {
				return Bundle{}, ErrBundle
			}
			if old, ok := hosts[e.Host.ID]; ok && old != *e.Host {
				return Bundle{}, ErrBundle
			}
			hosts[e.Host.ID] = *e.Host
		}
		if envelope.ExactMembers(parts["vless"], "uuid", "flow") != nil || envelope.ExactMembers(parts["tls"], "mode", "server_name", "public_key", "short_id") != nil {
			return Bundle{}, ErrBundle
		}
		if _, err := e.Compose(); err != nil {
			return Bundle{}, ErrBundle
		}
	}
	return b, nil
}
func (e Endpoint) Compose() (string, error) {
	if e.Protocol != "vless" || e.TLS.Mode != "reality" {
		return "", ErrBundle
	}
	address, err := netip.ParseAddr(e.Server)
	if err != nil || !address.Is4() || !address.IsGlobalUnicast() || address.IsPrivate() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(address) || netip.MustParsePrefix("198.18.0.0/15").Contains(address) {
		return "", ErrBundle
	}
	raw, _ := json.Marshal(LabProfile{e.Server, e.Port, e.VLESS.UUID, e.TLS.ServerName, e.TLS.PublicKey, e.TLS.ShortID, &e.VLESS.Flow})
	return ComposeLab(raw)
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
