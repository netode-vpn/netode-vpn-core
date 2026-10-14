package profile

import (
	"encoding/json"
	"errors"
	"net/netip"
	"netode.local/netcore/common/envelope"
	"time"
)

var ErrBundle = errors.New("invalid or unsupported neutral profile")

type Endpoint struct {
	ID       string  `json:"id"`
	Protocol string  `json:"protocol"`
	Server   string  `json:"server"`
	Port     uint16  `json:"port"`
	VLESS    VLESS   `json:"vless"`
	TLS      Reality `json:"tls"`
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
	if envelope.DecodeStrict(raw, &b) != nil || envelope.ExactMembers(raw, "v", "refresh_after", "offline_until", "entitlement_until", "endpoints") != nil || b.V != 1 || len(b.Endpoints) < 1 || len(b.Endpoints) > 32 || b.RefreshAfter < object.IssuedAt().Unix() || b.RefreshAfter > object.ExpiresAt().Unix() || b.OfflineUntil < object.ExpiresAt().Unix() || b.OfflineUntil > b.EntitlementUntil || b.EntitlementUntil <= object.IssuedAt().Unix() || b.EntitlementUntil > 253402300799 {
		return Bundle{}, ErrBundle
	}
	var fields struct {
		Endpoints []json.RawMessage `json:"endpoints"`
	}
	_ = json.Unmarshal(raw, &fields)
	seen := map[string]bool{}
	for i, e := range b.Endpoints {
		if envelope.ExactMembers(fields.Endpoints[i], "id", "protocol", "server", "port", "vless", "tls") != nil || len(e.ID) < 1 || len(e.ID) > 64 || seen[e.ID] {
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
