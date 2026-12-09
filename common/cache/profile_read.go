package cache

import (
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
)

// CachedProfile cryptographically verifies the stored signed profile bundle (v1/v2/v3),
// checks clock/revocation/entitlement deadlines, and returns the bundle alongside any
// stored ExpertSettings and Recovery endpoint ID without mutating state.
func CachedProfile(raw []byte, pin trust.Root, scope envelope.Scope, sample Sample) (profile.Bundle, *ExpertSettings, string, error) {
	s, roots, err := read(raw, pin)
	if err != nil {
		return profile.Bundle{}, nil, "", err
	}
	n, err := now(s.Clock, sample)
	if err != nil {
		return profile.Bundle{}, nil, "", err
	}
	b, err := cached(s, roots, scope, n)
	if err != nil {
		return profile.Bundle{}, nil, "", err
	}
	var expert *ExpertSettings
	if s.ExpertSettings != nil {
		copyES := *s.ExpertSettings
		expert = &copyES
	}
	recoveryID := ""
	if s.Recovery != nil {
		recoveryID = s.Recovery.EndpointID
	}
	return b, expert, recoveryID, nil
}
