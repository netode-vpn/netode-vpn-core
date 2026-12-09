package subscription

import (
	"bytes"
	"encoding/json"
	"netode.local/netcore/common/envelope"
)

type Entry struct {
	ID             string `json:"id"`
	Product        string `json:"product"`
	Status         string `json:"status"`
	PaidUntil      *int64 `json:"paid_until"`
	Permanent      bool   `json:"is_permanent"`
	AccessReason   string `json:"access_reason"`
	MeterAvailable bool   `json:"meter_available"`
}
type Inventory struct {
	V             int     `json:"v"`
	Account       string  `json:"account_scope"`
	Thumb         string  `json:"device_key_thumbprint"`
	Observed      int64   `json:"observed_at"`
	Selected      *string `json:"selected_subscription_id"`
	Subscriptions []Entry `json:"subscriptions"`
	Truncated     bool    `json:"truncated"`
}

func DecodeInventory(raw []byte, account, thumb string, now int64) (Inventory, error) {
	var value Inventory
	if len(raw) == 0 || len(raw) > 16384 || envelope.DecodeStrict(raw, &value) != nil || !inventoryMembers(raw, "selected_subscription_id", "v", "account_scope", "device_key_thumbprint", "observed_at", "selected_subscription_id", "subscriptions", "truncated") || value.V != 1 || account == "" || thumb == "" || value.Account != account || value.Thumb != thumb || value.Observed < 1 || value.Observed > 253402300799 || value.Observed > now+5 || value.Observed < now-300 || value.Subscriptions == nil || len(value.Subscriptions) > 32 {
		return value, ErrSnapshot
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || string(bytes.TrimSpace(fields["truncated"])) != "true" && string(bytes.TrimSpace(fields["truncated"])) != "false" {
		return value, ErrSnapshot
	}
	var entries []json.RawMessage
	if json.Unmarshal(fields["subscriptions"], &entries) != nil {
		return value, ErrSnapshot
	}
	seen := map[string]bool{}
	selected := value.Selected == nil
	for i, s := range value.Subscriptions {
		if !inventoryMembers(entries[i], "paid_until", "id", "product", "status", "paid_until", "is_permanent", "access_reason", "meter_available") || !decimal(s.ID) || seen[s.ID] || s.Product != "vpn" && s.Product != "vpn_mtproxy" && s.Product != "trial" || s.Permanent != (s.PaidUntil == nil) || s.PaidUntil != nil && (*s.PaidUntil < 1 || *s.PaidUntil > 253402300799) {
			return value, ErrSnapshot
		}
		var members map[string]json.RawMessage
		if json.Unmarshal(entries[i], &members) != nil {
			return value, ErrSnapshot
		}
		for _, k := range []string{"is_permanent", "meter_available"} {
			b := string(bytes.TrimSpace(members[k]))
			if b != "true" && b != "false" {
				return value, ErrSnapshot
			}
		}
		if s.Status != "active" && s.Status != "expired" && s.Status != "cancelled" && s.Status != "paused" && s.Status != "unknown" {
			return value, ErrSnapshot
		}
		switch s.AccessReason {
		case "active":
			if !s.MeterAvailable || s.Status != "active" || s.PaidUntil != nil && *s.PaidUntil <= value.Observed {
				return value, ErrSnapshot
			}
		case "expired", "cancelled", "paused", "unavailable", "trial_unverified", "not_started", "quota_exhausted":
		default:
			return value, ErrSnapshot
		}
		seen[s.ID] = true
		if value.Selected != nil && *value.Selected == s.ID {
			selected = true
		}
	}
	if !selected || value.Selected != nil && !decimal(*value.Selected) || value.Truncated && len(value.Subscriptions) != 32 {
		return value, ErrSnapshot
	}
	return value, nil
}

// Only the specified optional value may be null. Keep envelope's stricter
// rules unchanged for signing metadata and the other protocol consumers.
func inventoryMembers(raw []byte, nullable string, names ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		value, ok := fields[name]
		if !ok || name != nullable && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
	}
	return true
}
