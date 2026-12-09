package subscription

import (
	"strings"
	"testing"
)

const inventory = `{"v":1,"account_scope":"1","device_key_thumbprint":"device-a","observed_at":2000000000,"selected_subscription_id":"7","subscriptions":[{"id":"7","product":"vpn","status":"active","paid_until":2100000000,"is_permanent":false,"access_reason":"active","meter_available":true}],"truncated":false}`

func TestInventoryScopeBoundsAndUnconfirmedAccess(t *testing.T) {
	if _, err := DecodeInventory([]byte(inventory), "1", "device-a", 2000000000); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"account":            strings.Replace(inventory, `"account_scope":"1"`, `"account_scope":"2"`, 1),
		"device":             strings.Replace(inventory, "device-a", "device-b", 1),
		"stale":              strings.Replace(inventory, "2000000000", "1999999699", 1),
		"future":             strings.Replace(inventory, "2000000000", "2000000006", 1),
		"unknown":            strings.Replace(inventory, `"v":1`, `"v":1,"token":"secret"`, 1),
		"duplicate":          strings.Replace(inventory, `"v":1`, `"v":1,"v":1`, 1),
		"unconfirmed-active": strings.Replace(inventory, `"meter_available":true`, `"meter_available":false`, 1),
		"null-meter":         strings.Replace(inventory, `"meter_available":true`, `"meter_available":null`, 1),
		"invalid-selection":  strings.Replace(inventory, `"selected_subscription_id":"7"`, `"selected_subscription_id":"8"`, 1),
		"unbounded-null":     strings.Replace(inventory, `"paid_until":2100000000`, `"paid_until":null`, 1),
		"false-truncation":   strings.Replace(inventory, `"truncated":false`, `"truncated":true`, 1),
		"null-truncation":    strings.Replace(inventory, `"truncated":false`, `"truncated":null`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeInventory([]byte(raw), "1", "device-a", 2000000000); err == nil {
				t.Fatal("invalid inventory accepted")
			}
		})
	}
}

func TestEmptyAccountAndUnknownMeterAreExplicit(t *testing.T) {
	empty := `{"v":1,"account_scope":"1","device_key_thumbprint":"device-a","observed_at":2000000000,"selected_subscription_id":null,"subscriptions":[],"truncated":false}`
	if _, err := DecodeInventory([]byte(empty), "1", "device-a", 2000000000); err != nil {
		t.Fatal(err)
	}
	unknown := strings.Replace(strings.Replace(inventory, `"access_reason":"active"`, `"access_reason":"unavailable"`, 1), `"meter_available":true`, `"meter_available":false`, 1)
	if _, err := DecodeInventory([]byte(unknown), "1", "device-a", 2000000000); err != nil {
		t.Fatal(err)
	}
}
