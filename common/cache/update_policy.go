package cache

import (
	"encoding/json"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/common/update"
)

type updatePolicyStatus struct {
	Configured  bool                `json:"configured"`
	Restriction *update.Restriction `json:"restriction,omitempty"`
	ExpiresAt   int64               `json:"expires_at,omitempty"`
}

func installUpdatePolicy(s *State, roots map[uint64]trust.Root, rootVersion uint64, at int64, raw json.RawMessage) (bool, error) {
	d, err := currentUpdateDelegation(*s, roots, rootVersion, at)
	if err != nil {
		return false, err
	}
	candidate, err := verifyObject(raw, d, envelope.Scope{}, at, envelope.UpdatePolicy)
	if err != nil {
		return false, err
	}
	if candidate.ExpiresAt().Sub(candidate.IssuedAt()) > update.MaxPolicyLifetime {
		return false, envelope.ErrTime
	}
	if _, err := update.DecodePolicy(candidate.Data()); err != nil {
		return false, err
	}
	changed, err := compareUpdateObject(s.UpdatePolicy, roots, at, envelope.UpdatePolicy, candidate)
	if err != nil || !changed {
		return false, err
	}
	s.UpdatePolicy = &SavedProfile{Accepted{raw, at}, *s.Delegation, at}
	return true, nil
}

func criticalUpdateStatus(s State, roots map[uint64]trust.Root, rootVersion uint64, at int64, target update.PolicyTarget) updatePolicyStatus {
	var status updatePolicyStatus
	d, err := currentUpdateDelegation(s, roots, rootVersion, at)
	if err != nil {
		return status
	}
	for _, role := range d.Roles {
		if role.Kind == envelope.UpdatePolicy && role.NotBefore <= at && at < role.NotAfter {
			status.Configured = true
			break
		}
	}
	if !status.Configured || s.UpdatePolicy == nil {
		return status
	}
	policy, err := verifyObject(s.UpdatePolicy.Raw, d, envelope.Scope{}, at, envelope.UpdatePolicy)
	if err != nil || policy.ExpiresAt().Sub(policy.IssuedAt()) > update.MaxPolicyLifetime {
		return status
	}
	rules, err := update.DecodePolicy(policy.Data())
	if err != nil {
		return status
	}
	for _, rule := range rules {
		if rule.PackageID == target.PackageID && target.VersionCode < rule.MinVersionCode {
			status.Restriction = &rule
			status.ExpiresAt = policy.ExpiresAt().Unix()
			break
		}
	}
	return status
}
