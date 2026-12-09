package account

import (
	"encoding/base64"
	"encoding/json"
	"netode.local/netcore/common/envelope"
	"unicode"
	"unicode/utf8"
)

func DeviceID(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(value) == 43 && len(decoded) == 32
}

func ValidateDevices(raw []byte, expectedAccount, expectedThumb string) error {
	var snapshot struct {
		V         int               `json:"v"`
		Account   string            `json:"account_scope"`
		Thumb     string            `json:"device_key_thumbprint"`
		Truncated *bool             `json:"truncated"`
		Devices   []json.RawMessage `json:"devices"`
	}
	if len(raw) > 32768 ||
		envelope.ExactMembers(raw, "v", "account_scope", "device_key_thumbprint", "truncated", "devices") != nil ||
		envelope.DecodeStrict(raw, &snapshot) != nil || snapshot.V != 1 ||
		!binding(snapshot.Account, snapshot.Thumb, expectedAccount, expectedThumb) ||
		snapshot.Truncated == nil || len(snapshot.Devices) < 1 || len(snapshot.Devices) > 50 ||
		*snapshot.Truncated && len(snapshot.Devices) != 50 {
		return ErrResponse
	}
	seen := make(map[string]bool, len(snapshot.Devices))
	current := 0
	for _, entry := range snapshot.Devices {
		var device struct {
			ID      string `json:"id"`
			Model   string `json:"model"`
			Version string `json:"version"`
			Created int64  `json:"signed_in_at"`
			Active  int64  `json:"last_active_at"`
			Current bool   `json:"current"`
		}
		if !exact(entry, "id", "model", "version", "signed_in_at", "last_active_at", "current") ||
			envelope.DecodeStrict(entry, &device) != nil || !DeviceID(device.ID) || seen[device.ID] ||
			!deviceText(device.Model, 80) || !deviceText(device.Version, 32) ||
			device.Created < 1 || device.Active < device.Created || device.Active > 253402300799 {
			return ErrResponse
		}
		seen[device.ID] = true
		if device.Current {
			current++
		}
	}
	if current != 1 {
		return ErrResponse
	}
	return nil
}

func deviceText(value string, limit int) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > limit {
		return false
	}
	for _, r := range value {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
