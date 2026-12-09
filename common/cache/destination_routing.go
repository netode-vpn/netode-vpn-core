package cache

import (
	"encoding/json"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/routing"
)

func validDestinationRouting(op string, raw json.RawMessage) bool {
	const maxRevision = 9007199254740991
	switch op {
	case "destination_rules_status":
		var params map[string]json.RawMessage
		return json.Unmarshal(raw, &params) == nil && params != nil && len(params) == 0
	case "apply_destination_rules":
		var request struct {
			Revision int64 `json:"expected_revision"`
		}
		return envelope.ExactMembers(raw, "expected_revision") == nil &&
			envelope.DecodeStrict(raw, &request) == nil && request.Revision >= 0 && request.Revision <= maxRevision
	case "remove_destination_rule":
		var request struct {
			Revision int64 `json:"expected_revision"`
			Index    int   `json:"index"`
		}
		return envelope.ExactMembers(raw, "expected_revision", "index") == nil &&
			envelope.DecodeStrict(raw, &request) == nil &&
			request.Revision >= 0 && request.Revision <= maxRevision && request.Index >= 0 && request.Index < 256
	default:
		var request struct {
			Revision int64           `json:"expected_revision"`
			Rule     json.RawMessage `json:"rule"`
		}
		if envelope.ExactMembers(raw, "expected_revision", "rule") != nil || envelope.DecodeStrict(raw, &request) != nil ||
			request.Revision < 0 || request.Revision > maxRevision || envelope.ExactMembers(request.Rule, "kind", "value", "action") != nil {
			return false
		}
		var rule routing.DestinationRule
		return envelope.DecodeStrict(request.Rule, &rule) == nil && len(rule.Value) <= 1024 &&
			(rule.Kind == routing.Domain || rule.Kind == routing.Suffix || rule.Kind == routing.IP) &&
			(rule.Action == routing.VPN || rule.Action == routing.Direct)
	}
}
