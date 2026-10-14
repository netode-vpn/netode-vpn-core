package cache

import (
	"encoding/json"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
)

// StoredScope derives only from an ALREADY ACCEPTED, encrypted platform cache.
// Fresh downloads still require a separately authenticated session scope.
func StoredScope(raw []byte, pin trust.Root) (envelope.Scope, bool, error) {
	s, roots, e := read(raw, pin)
	if e != nil {
		return envelope.Scope{}, false, e
	}
	if s.Profile == nil {
		return envelope.Scope{}, false, nil
	}
	var wire struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(s.Profile.Raw, &wire) != nil {
		return envelope.Scope{}, false, ErrState
	}
	p, e := envelope.DecodeBase64(wire.Payload)
	if e != nil {
		return envelope.Scope{}, false, ErrState
	}
	defer clear(p)
	var meta struct {
		Scope envelope.Scope `json:"scope"`
	}
	if json.Unmarshal(p, &meta) != nil {
		return envelope.Scope{}, false, ErrState
	}
	d, _, e := trustAt(s.Profile.Trust, roots, s.Profile.At)
	if e != nil {
		return meta.Scope, false, e
	}
	o, e := verifyObject(s.Profile.Raw, d, meta.Scope, s.Profile.At, envelope.Profile)
	if e != nil {
		return meta.Scope, false, e
	}
	cp, _ := checkpoint(s, envelope.Profile, meta.Scope)
	if cp != o.Checkpoint() || s.Profile.FreshAt != s.Profile.At || s.Profile.At <= 0 {
		return meta.Scope, false, ErrState
	}
	return meta.Scope, true, nil
}
func CurrentTime(raw []byte, pin trust.Root, sample Sample) (int64, error) {
	s, _, e := read(raw, pin)
	if e != nil {
		return 0, e
	}
	return now(s.Clock, sample)
}
