package cache

import (
	"encoding/json"

	"netode.local/netcore/common/envelope"
)

func validNetworkSettings(op string, raw json.RawMessage) bool {
	if op == "network_settings_status" {
		var params map[string]json.RawMessage
		return json.Unmarshal(raw, &params) == nil && params != nil && len(params) == 0
	}
	if op == "set_russian_sites_direct" || op == "set_kill_switch_soft" {
		var params struct {
			Enabled *bool `json:"enabled"`
		}
		return envelope.ExactMembers(raw, "enabled") == nil &&
			envelope.DecodeStrict(raw, &params) == nil &&
			params.Enabled != nil
	}

	var params struct {
		Revision uint64 `json:"expected_revision"`
		MTU      int    `json:"mtu"`
		AllowLAN *bool  `json:"allow_lan"`
	}
	fields := []string{"expected_revision"}
	if op == "set_network_mtu" {
		fields = append(fields, "mtu")
	}
	if op == "set_network_lan" {
		fields = append(fields, "allow_lan")
	}
	return envelope.ExactMembers(raw, fields...) == nil &&
		envelope.DecodeStrict(raw, &params) == nil &&
		params.Revision <= envelope.MaxSequence &&
		(op != "set_network_lan" || params.AllowLAN != nil) &&
		(params.MTU == 0 || (params.MTU >= 1280 && params.MTU <= 1500))
}
