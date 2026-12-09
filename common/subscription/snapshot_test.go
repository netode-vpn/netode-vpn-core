package subscription

import (
	"strings"
	"testing"
)

const valid = `{"v":1,"account_scope":"1","device_key_thumbprint":"device-a","observed_at":2000000000,"subscription":{"id":"7","product":"vpn","status":"active","access_reason":"active","starts_at":1900000000,"paid_until":2100000000,"traffic_used_bytes":400,"traffic_limit_bytes":1000,"devices_limit":2,"is_permanent":false}}`

func TestScopeTimeAndMalformedFieldsRejected(t *testing.T) {
	if _, err := Decode([]byte(valid), "1", "device-a", 2000000000); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"foreign-account":     strings.Replace(valid, `"account_scope":"1"`, `"account_scope":"2"`, 1),
		"foreign-device":      strings.Replace(valid, "device-a", "device-b", 1),
		"future":              strings.Replace(valid, "2000000000", "2000000010", 1),
		"unknown-member":      strings.Replace(valid, `"v":1`, `"v":1,"token":"secret"`, 1),
		"negative-traffic":    strings.Replace(valid, `"traffic_used_bytes":400`, `"traffic_used_bytes":-1`, 1),
		"unsafe-integer":      strings.Replace(valid, `"traffic_used_bytes":400`, `"traffic_used_bytes":9007199254740992`, 1),
		"null-boolean":        strings.Replace(valid, `"is_permanent":false`, `"is_permanent":null`, 1),
		"duplicate":           strings.Replace(valid, `"v":1`, `"v":1,"v":1`, 1),
		"inconsistent-active": strings.Replace(valid, `"traffic_used_bytes":400`, `"traffic_used_bytes":1001`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode([]byte(raw), "1", "device-a", 2000000000); err == nil {
				t.Fatal("malformed/foreign response accepted")
			}
		})
	}
}

func TestUnlimitedPermanentAndExhaustionAreDisplayOnly(t *testing.T) {
	unlimited := strings.Replace(valid, `"traffic_limit_bytes":1000`, `"traffic_limit_bytes":null`, 1)
	unlimited = strings.Replace(unlimited, `"paid_until":2100000000`, `"paid_until":null`, 1)
	unlimited = strings.Replace(unlimited, `"is_permanent":false`, `"is_permanent":true`, 1)
	if _, err := Decode([]byte(unlimited), "1", "device-a", 2000000000); err != nil {
		t.Fatal(err)
	}
	exhausted := strings.Replace(valid, `"traffic_used_bytes":400`, `"traffic_used_bytes":1100`, 1)
	exhausted = strings.Replace(exhausted, `"access_reason":"active"`, `"access_reason":"quota_exhausted"`, 1)
	if _, err := Decode([]byte(exhausted), "1", "device-a", 2000000000); err != nil {
		t.Fatal(err)
	}
}
