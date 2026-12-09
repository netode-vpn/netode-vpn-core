package cache

import (
	"bytes"
	"encoding/json"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
)

const MaxMetadataBytes = 256 * 1024

// Bundle is a public container, not a new authority. Every member is signed.
// Roots are the complete ordered rotation chain after the application's pin.
type MetadataBundle struct {
	V             int               `json:"v"`
	Roots         []json.RawMessage `json:"roots"`
	Delegation    json.RawMessage   `json:"delegation"`
	Bootstrap     json.RawMessage   `json:"bootstrap"`
	RoutingPreset json.RawMessage   `json:"routing_preset,omitempty"`
}

func DecodeMetadata(raw []byte) (MetadataBundle, error) {
	var b MetadataBundle
	if len(raw) == 0 || len(raw) > MaxMetadataBytes || envelope.DecodeStrict(raw, &b) != nil ||
		!validMetadataMembers(raw, b.RoutingPreset) || b.V != 1 || b.Roots == nil || len(b.Roots) > 32 || len(b.Delegation) == 0 || len(b.Bootstrap) == 0 {
		return b, ErrRequest
	}
	return b, nil
}

func validMetadataMembers(raw, preset []byte) bool {
	members := []string{"v", "roots", "delegation", "bootstrap"}
	if len(preset) != 0 {
		members = append(members, "routing_preset")
	}
	return envelope.ExactMembers(raw, members...) == nil
}

// SeedMetadata is only for an immutable application-bundled public seed on an
// EMPTY store. It establishes historical version floors and a locator, never
// paid access. Network responses must instead use Apply at the current time.
func SeedMetadata(bundle []byte, pin trust.Root, sample Sample) ([]byte, error) {
	n, err := now(Clock{}, sample)
	if err != nil {
		return nil, err
	}
	b, err := DecodeMetadata(bundle)
	if err != nil {
		return nil, err
	}
	var wire struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(b.Bootstrap, &wire) != nil {
		return nil, ErrRequest
	}
	payload, err := envelope.DecodeBase64(wire.Payload)
	if err != nil {
		return nil, err
	}
	var hint struct {
		Issued int64 `json:"issued_at"`
	}
	if json.Unmarshal(payload, &hint) != nil || hint.Issued <= 0 || hint.Issued > n {
		return nil, ErrRequest
	}
	historical := sample
	historical.Wall = hint.Issued
	request, _ := json.Marshal(map[string]any{"v": 2, "id": "bundled-seed", "op": "install_metadata", "params": map[string]any{"bundle": json.RawMessage(bundle)}})
	r, err := Apply(nil, request, pin, envelope.Scope{}, historical)
	if err != nil {
		return nil, err
	}
	s, _, err := read(r.State, pin)
	clear(r.State)
	if err != nil {
		return nil, err
	}
	// Do not anchor elapsed time to the seed's historical timestamp.
	s.Clock = advance(Clock{}, sample, n)
	return json.Marshal(s)
}

func applyMetadata(raw, bundle []byte, id string, pin trust.Root, scope envelope.Scope, sample Sample) (Result, error) {
	b, err := DecodeMetadata(bundle)
	if err != nil {
		return Result{}, err
	}
	s, _, err := read(raw, pin)
	if err != nil {
		return Result{}, err
	}
	// Work on private copies. The platform commits only the final whole result;
	// bad bootstrap cannot leave a newer delegation/root with no usable locator.
	next := append([]byte(nil), raw...)
	defer func() { clear(next) }()
	changed := false
	step := func(op string, body json.RawMessage) error {
		request, _ := json.Marshal(map[string]any{"v": 2, "id": id, "op": op, "params": map[string]any{"envelope": body}})
		r, e := Apply(next, request, pin, scope, sample)
		if e != nil {
			return e
		}
		changed = changed || r.Response.Code == "OK"
		clear(next)
		next = append([]byte(nil), r.State...)
		return nil
	}
	for i, rotation := range b.Roots {
		if i < len(s.Roots) {
			var old, new bytes.Buffer
			if json.Compact(&old, s.Roots[i].Raw) != nil || json.Compact(&new, rotation) != nil || !bytes.Equal(old.Bytes(), new.Bytes()) {
				return Result{}, trust.ErrTrust
			}
			continue
		}
		if err = step("rotate_root", rotation); err != nil {
			return Result{}, err
		}
	}
	if len(b.Roots) < len(s.Roots) {
		return Result{}, envelope.ErrRollback
	}
	if err = step("install_trust", b.Delegation); err != nil {
		return Result{}, err
	}
	if err = step("install_bootstrap", b.Bootstrap); err != nil {
		return Result{}, err
	}
	if len(b.RoutingPreset) != 0 {
		if err = step("install_routing_preset", b.RoutingPreset); err != nil {
			return Result{}, err
		}
	}
	code := "UNCHANGED"
	if changed {
		code = "OK"
	}
	return Result{State: append(json.RawMessage(nil), next...), Response: Reply{V: 2, ID: id, Code: code}}, nil
}

func metadataStatus(s State, roots map[uint64]trust.Root, n int64) (map[string]any, error) {
	if _, err := bootstrapAt(s, roots, n, true); err != nil {
		return nil, err
	}
	d, _, err := trustAt(s.Bootstrap.Trust, roots, s.Bootstrap.At)
	if err != nil {
		return nil, err
	}
	o, err := verifyObject(s.Bootstrap.Raw, d, envelope.Scope{}, s.Bootstrap.At, envelope.Bootstrap)
	if err != nil {
		return nil, err
	}
	// This is a scheduling hint, never an extension of signed acceptance time.
	expires := o.ExpiresAt().Unix()
	refresh := s.Bootstrap.At + (expires-s.Bootstrap.At)/2
	if refresh > s.Bootstrap.At+6*3600 {
		refresh = s.Bootstrap.At + 6*3600
	}
	latest, _, err := trustAt(*s.Delegation, roots, s.Delegation.At)
	if err != nil {
		return nil, err
	}
	if refresh > latest.ExpiresAt-6*3600 {
		refresh = latest.ExpiresAt - 6*3600
	}
	return map[string]any{"refresh_due": n >= refresh, "refresh_after": refresh, "expires_at": expires, "fresh_at": s.Bootstrap.FreshAt,
		"delegation_version": latest.Version, "delegation_expires_at": latest.ExpiresAt}, nil
}
