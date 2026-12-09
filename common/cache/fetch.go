package cache

import (
	"encoding/json"
	"errors"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
)

func cachedBootstrap(s State, roots map[uint64]trust.Root, n int64) (fetch.Manifest, error) {
	return bootstrapAt(s, roots, n, false)
}

// IsNetodeSubscription uses only current credentials metadata.
func IsNetodeSubscription(raw []byte, pin trust.Root, sample Sample, input string) (bool, error) {
	s, roots, err := read(raw, pin)
	if err != nil {
		return false, err
	}
	n, err := now(s.Clock, sample)
	if err != nil {
		return false, err
	}
	m, err := cachedBootstrap(s, roots, n)
	return m.SubscriptionToken(input) != "", err
}

// locatorOnly permits historical expiry solely for unauthenticated metadata
// delivery. Historical signatures, current revocations and TLS identities still
// apply. This policy MUST NOT be used for credentials, sessions or profiles.
func bootstrapAt(s State, roots map[uint64]trust.Root, n int64, locatorOnly bool) (fetch.Manifest, error) {
	saved := s.Bootstrap
	if saved == nil || s.Delegation == nil {
		return fetch.Manifest{}, ErrMissing
	}
	d, _, err := trustAt(saved.Trust, roots, saved.At)
	if err != nil {
		return fetch.Manifest{}, ErrState
	}
	o, err := verifyObject(saved.Raw, d, envelope.Scope{}, saved.At, envelope.Bootstrap)
	if err != nil {
		return fetch.Manifest{}, err
	}
	cp, _ := checkpoint(s, envelope.Bootstrap, envelope.Scope{})
	if cp != o.Checkpoint() || saved.FreshAt != saved.At || saved.At <= 0 || saved.At > n {
		return fetch.Manifest{}, ErrState
	}
	latest, _, err := trustAt(*s.Delegation, roots, s.Delegation.At)
	if err != nil {
		return fetch.Manifest{}, err
	}
	var wire struct {
		Signatures []struct {
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	}
	_ = json.Unmarshal(saved.Raw, &wire)
	for _, id := range latest.Revoked {
		if id == wire.Signatures[0].KeyID {
			return fetch.Manifest{}, trust.ErrTrust
		}
	}
	if !locatorOnly && n >= o.ExpiresAt().Unix() {
		return fetch.Manifest{}, envelope.ErrTime
	}
	m, err := fetch.DecodeManifest(o)
	if err != nil {
		return m, err
	}
	digest, err := fetch.IdentityDigest(m)
	if err != nil || latest.APIIdentityDigest == "" || digest != latest.APIIdentityDigest {
		return m, trust.ErrTrust
	}
	return m, nil
}

// PrepareMetadataFetch never authorizes an expired paid endpoint. Only the
// metadata locator may be historical; the response must pass Apply atomically.
func PrepareMetadataFetch(raw []byte, pin trust.Root, scope envelope.Scope, sample Sample) (nodes []profile.Endpoint, manifest fetch.Manifest, routingOnly bool, err error) {
	s, roots, err := read(raw, pin)
	if err != nil {
		return nil, fetch.Manifest{}, false, err
	}
	n, err := now(s.Clock, sample)
	if err != nil {
		return nil, fetch.Manifest{}, false, err
	}
	m, err := bootstrapAt(s, roots, n, true)
	if err != nil {
		return nil, m, false, err
	}
	routingOnly = s.RoutingPreset != nil
	b, err := cached(s, roots, scope, n)
	if err != nil {
		if errors.Is(err, ErrMissing) {
			return nil, m, routingOnly, nil
		}
		if errors.Is(err, trust.ErrTrust) || errors.Is(err, envelope.ErrTime) {
			if _, verified := verifiedCached(s, roots, scope, n); verified == nil {
				return nil, m, routingOnly, nil
			}
		}
		return nil, m, false, err
	}
	nodes = append([]profile.Endpoint{}, b.Endpoints...)
	if len(nodes) > 3 {
		nodes = nodes[:3]
	}
	return nodes, m, routingOnly, nil
}

// PrepareFetch is private worker input, never an IPC response. It does not arm TUN recovery.
func PrepareFetch(raw []byte, pin trust.Root, scope envelope.Scope, sample Sample) ([]profile.Endpoint, fetch.Manifest, error) {
	return prepareFetch(raw, pin, scope, sample, false)
}

// PrepareMobileFetch permits cold authentication from trusted bootstrap metadata.
// Unusable paid access is never extended; only verified, currently usable nodes
// become fallback transports. This read does not mutate any cache or checkpoint.
func PrepareMobileFetch(raw []byte, pin trust.Root, scope envelope.Scope, sample Sample) ([]profile.Endpoint, fetch.Manifest, error) {
	return prepareFetch(raw, pin, scope, sample, true)
}

func prepareFetch(raw []byte, pin trust.Root, scope envelope.Scope, sample Sample, bootstrapOnly bool) ([]profile.Endpoint, fetch.Manifest, error) {
	s, roots, err := read(raw, pin)
	if err != nil {
		return nil, fetch.Manifest{}, err
	}
	n, err := now(s.Clock, sample)
	if err != nil {
		return nil, fetch.Manifest{}, err
	}
	m, err := cachedBootstrap(s, roots, n)
	if err != nil {
		return nil, m, err
	}
	b, err := cached(s, roots, scope, n)
	if err != nil {
		if bootstrapOnly {
			if errors.Is(err, ErrMissing) {
				return nil, m, nil
			}
			if errors.Is(err, trust.ErrTrust) || errors.Is(err, envelope.ErrTime) {
				// Recovery after revocation still requires an authentic historical
				// profile. Corrupt state/signatures remain fatal.
				if _, verifyErr := verifiedCached(s, roots, scope, n); verifyErr == nil {
					return nil, m, nil
				}
			}
		}
		return nil, m, err
	}
	nodes := append([]profile.Endpoint{}, b.Endpoints...)
	if s.Recovery != nil {
		for i, node := range nodes {
			if node.ID == s.Recovery.EndpointID {
				nodes[0], nodes[i] = nodes[i], nodes[0]
				break
			}
		}
	}
	if len(nodes) > 3 {
		nodes = nodes[:3]
	}
	return nodes, m, nil
}
