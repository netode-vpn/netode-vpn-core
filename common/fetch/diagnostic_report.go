package fetch

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"

	"netode.local/netcore/common/envelope"
)

const DiagnosticReportPath = "/api/m/v1/support/diagnostic-reports"

var diagnosticKey = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var diagnosticVersion = regexp.MustCompile(`^[A-Za-z0-9.+_-]{1,32}$`)

func validDiagnosticReport(raw []byte) bool {
	var fields map[string]json.RawMessage
	members := []string{"v", "classic", "on_demand", "phase", "network_available", "internet_validated",
		"vpn_allowed", "profile", "servers", "api_access", "failure", "app_version", "android_api"}
	if len(raw) > 1024 || envelope.DecodeStrict(raw, &fields) != nil || len(fields) != len(members) {
		return false
	}
	for _, name := range members {
		if _, ok := fields[name]; !ok {
			return false
		}
	}
	isNull := func(name string) bool { return bytes.Equal(bytes.TrimSpace(fields[name]), []byte("null")) }
	var version, api int
	var classic, onDemand *bool
	if json.Unmarshal(fields["v"], &version) != nil || version != 1 ||
		json.Unmarshal(fields["classic"], &classic) != nil || classic == nil ||
		json.Unmarshal(fields["on_demand"], &onDemand) != nil || onDemand == nil ||
		json.Unmarshal(fields["android_api"], &api) != nil || !isNull("android_api") && (api < 1 || api > 999) ||
		*classic != isNull("api_access") {
		return false
	}
	for _, name := range []string{"network_available", "internet_validated", "vpn_allowed"} {
		var flag *bool
		if json.Unmarshal(fields[name], &flag) != nil {
			return false
		}
	}
	allowed := func(name string, nullable bool, values ...string) bool {
		var value string
		if isNull(name) {
			return nullable
		}
		return json.Unmarshal(fields[name], &value) == nil && slices.Contains(values, value)
	}
	var app string
	return json.Unmarshal(fields["app_version"], &app) == nil && (isNull("app_version") || diagnosticVersion.MatchString(app)) &&
		allowed("phase", true, "STOPPED", "STARTING", "CONNECTED", "STOPPING", "FAILED") &&
		allowed("profile", false, "UNKNOWN", "CLASSIC_SELECTED", "READY", "MISSING", "TIME_INVALID", "REJECTED") &&
		allowed("servers", false, "NOT_CHECKED", "CHECKING", "REACHABLE", "UNREACHABLE", "LIMITED") &&
		allowed("api_access", true, "UNCHECKED", "CHECKING", "AVAILABLE", "UNAVAILABLE", "THROTTLED", "SETTINGS_ERROR", "LOCAL_ERROR") &&
		allowed("failure", true, "NETWORK", "PERMISSION", "PROFILE", "ROUTING", "TUNNEL", "SERVER", "UNKNOWN")
}

func ValidateDiagnosticReceipt(raw []byte, key string) error {
	var receipt struct {
		V            int    `json:"v"`
		Accepted     bool   `json:"accepted"`
		OperationKey string `json:"operation_key"`
	}
	if envelope.ExactMembers(raw, "v", "accepted", "operation_key") != nil ||
		envelope.DecodeStrict(raw, &receipt) != nil || receipt.V != 1 || !receipt.Accepted || receipt.OperationKey != key {
		return ErrPolicy
	}
	return nil
}
