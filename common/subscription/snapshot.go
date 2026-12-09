// Package subscription validates display-only account data. It never grants VPN access.
package subscription

import (
	"bytes"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/envelope"
)

var ErrSnapshot = errors.New("subscription response rejected")

const MaxInteger int64 = 9007199254740991

type Subscription struct {
	ID           string `json:"id"`
	Product      string `json:"product"`
	Status       string `json:"status"`
	AccessReason string `json:"access_reason"`
	StartsAt     int64  `json:"starts_at"`
	PaidUntil    *int64 `json:"paid_until"`
	TrafficUsed  int64  `json:"traffic_used_bytes"`
	TrafficLimit *int64 `json:"traffic_limit_bytes"`
	DevicesLimit int64  `json:"devices_limit"`
	Permanent    bool   `json:"is_permanent"`
}
type Snapshot struct {
	V            int          `json:"v"`
	Account      string       `json:"account_scope"`
	Thumb        string       `json:"device_key_thumbprint"`
	Observed     int64        `json:"observed_at"`
	Subscription Subscription `json:"subscription"`
}

func Decode(raw []byte, account, thumb string, now int64) (Snapshot, error) {
	var value Snapshot
	if len(raw) == 0 || len(raw) > 16384 || envelope.DecodeStrict(raw, &value) != nil || envelope.ExactMembers(raw, "v", "account_scope", "device_key_thumbprint", "observed_at", "subscription") != nil || value.V != 1 || account == "" || thumb == "" || value.Account != account || value.Thumb != thumb || value.Observed < 1 || value.Observed > 253402300799 || value.Observed > now+5 || value.Observed < now-300 {
		return value, ErrSnapshot
	}
	// Retain the nested object for exact field checks without coercion.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return value, ErrSnapshot
	}
	var nested map[string]json.RawMessage
	if json.Unmarshal(fields["subscription"], &nested) != nil {
		return value, ErrSnapshot
	}
	if len(nested) != 10 {
		return value, ErrSnapshot
	}
	for _, key := range []string{"id", "product", "status", "access_reason", "starts_at", "paid_until", "traffic_used_bytes", "traffic_limit_bytes", "devices_limit", "is_permanent"} {
		raw, ok := nested[key]
		if !ok || key != "paid_until" && key != "traffic_limit_bytes" && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return value, ErrSnapshot
		}
	}
	permanent := string(bytes.TrimSpace(nested["is_permanent"]))
	if permanent != "true" && permanent != "false" {
		return value, ErrSnapshot
	}
	s := value.Subscription
	if !decimal(s.ID) || s.Product != "vpn" && s.Product != "vpn_mtproxy" && s.Product != "trial" || s.StartsAt < 1 || s.StartsAt > 253402300799 || s.TrafficUsed < 0 || s.TrafficUsed > MaxInteger || s.TrafficLimit != nil && (*s.TrafficLimit < 1 || *s.TrafficLimit > MaxInteger) || s.DevicesLimit < 1 || s.DevicesLimit > 100000 || s.Permanent != (s.PaidUntil == nil) || s.PaidUntil != nil && (*s.PaidUntil < 1 || *s.PaidUntil > 253402300799) {
		return value, ErrSnapshot
	}
	if s.Status != "active" && s.Status != "expired" && s.Status != "cancelled" && s.Status != "paused" && s.Status != "unknown" {
		return value, ErrSnapshot
	}
	switch s.AccessReason {
	case "active":
		if s.Status != "active" || s.StartsAt > value.Observed || s.PaidUntil != nil && *s.PaidUntil <= value.Observed || s.TrafficLimit != nil && s.TrafficUsed >= *s.TrafficLimit {
			return value, ErrSnapshot
		}
	case "expired", "cancelled", "paused", "unavailable", "trial_unverified", "not_started", "quota_exhausted":
	default:
		return value, ErrSnapshot
	}
	return value, nil
}
func decimal(value string) bool {
	if len(value) < 1 || len(value) > 10 || value[0] == '0' {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
