package update

import (
	"encoding/json"
	"time"

	"netode.local/netcore/common/envelope"
)

const MaxPolicyLifetime = 7 * 24 * time.Hour
const CheckoutCreate = "checkout_create"

type Restriction struct {
	PackageID      string `json:"package_id"`
	Feature        string `json:"feature"`
	MinVersionCode int64  `json:"min_version_code"`
	Reason         string `json:"reason"`
	Recovery       string `json:"recovery"`
}

type PolicyTarget struct {
	PackageID   string `json:"package_id"`
	VersionCode int64  `json:"version_code"`
}

func DecodePolicyTarget(raw []byte) (PolicyTarget, error) {
	var target PolicyTarget
	if envelope.ExactMembers(raw, "package_id", "version_code") != nil || envelope.DecodeStrict(raw, &target) != nil ||
		len(target.PackageID) > 255 || !packageID.MatchString(target.PackageID) ||
		target.VersionCode <= 0 || target.VersionCode > maxVersionCode {
		return PolicyTarget{}, ErrManifest
	}
	return target, nil
}

func DecodePolicy(raw []byte) ([]Restriction, error) {
	var policy struct {
		Restrictions []json.RawMessage `json:"restrictions"`
	}
	if len(raw) > 16*1024 || envelope.ExactMembers(raw, "restrictions") != nil ||
		envelope.DecodeStrict(raw, &policy) != nil || policy.Restrictions == nil || len(policy.Restrictions) > 16 {
		return nil, ErrManifest
	}
	rules := make([]Restriction, 0, len(policy.Restrictions))
	seen := map[string]bool{}
	for _, raw := range policy.Restrictions {
		var rule Restriction
		if envelope.ExactMembers(raw, "package_id", "feature", "min_version_code", "reason", "recovery") != nil ||
			envelope.DecodeStrict(raw, &rule) != nil || len(rule.PackageID) > 255 || !packageID.MatchString(rule.PackageID) ||
			seen[rule.PackageID] || rule.Feature != CheckoutCreate || rule.MinVersionCode < 2 ||
			rule.MinVersionCode > maxVersionCode || rule.Reason != "security_fix" || rule.Recovery != "update_app" {
			return nil, ErrManifest
		}
		rules = append(rules, rule)
		seen[rule.PackageID] = true
	}
	return rules, nil
}
