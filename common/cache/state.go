// Package cache implements pure transactions. The platform must execute Apply
// inside the SAME atomic update that reads and writes the encrypted state.
package cache

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
	"time"
)

const MaxStateBytes = 2 * 1024 * 1024
const MaxRequestBytes = 384 * 1024

var ErrState = errors.New("invalid cache state")
var ErrRequest = errors.New("invalid core request")
var ErrMissing = errors.New("profile unavailable")
var ErrClock = errors.New("clock requires synchronization")

type Sample struct {
	Wall    int64 `json:"wall"`
	Elapsed int64 `json:"elapsed"`
	Boot    int64 `json:"boot"`
}
type Clock struct {
	Unix    int64 `json:"unix"`
	Elapsed int64 `json:"elapsed"`
	Boot    int64 `json:"boot"`
	Floor   int64 `json:"floor"`
}
type Accepted struct {
	Raw json.RawMessage `json:"raw"`
	At  int64           `json:"at"`
}
type SavedProfile struct {
	Accepted
	Trust   Accepted `json:"trust"`
	FreshAt int64    `json:"fresh_at"`
}
type State struct {
	V           int                   `json:"v"`
	Clock       Clock                 `json:"clock"`
	Roots       []Accepted            `json:"roots"`
	Delegation  *Accepted             `json:"delegation"`
	Profile     *SavedProfile         `json:"profile"`
	Checkpoints []envelope.Checkpoint `json:"checkpoints"`
	Recovery    *Recovery             `json:"recovery,omitempty"`
	Bootstrap   *SavedProfile         `json:"bootstrap,omitempty"`
}

// Local intent, authenticated by the platform store; never supplied by a mirror.
type Recovery struct {
	EndpointID string `json:"endpoint_id"`
	Desired    bool   `json:"desired"`
}
type Request struct {
	V      int             `json:"v"`
	ID     string          `json:"id"`
	Op     string          `json:"op"`
	Params json.RawMessage `json:"params"`
}
type Reply struct {
	V    int    `json:"v"`
	ID   string `json:"id"`
	Code string `json:"code"`
	Data any    `json:"data"`
}
type Result struct {
	State    json.RawMessage `json:"state"`
	Response Reply           `json:"response"`
	Config   string          `json:"config"`
	Node     string          `json:"node"`
}

func ParseRequest(raw []byte) (Request, error) {
	var r Request
	if len(raw) == 0 || len(raw) > MaxRequestBytes || envelope.DecodeStrict(raw, &r) != nil || envelope.ExactMembers(raw, "v", "id", "op", "params") != nil || r.V != 2 || len(r.ID) < 1 || len(r.ID) > 64 {
		return r, ErrRequest
	}
	for _, c := range r.ID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return r, ErrRequest
		}
	}
	switch r.Op {
	case "capabilities", "status", "stop", "profile_status", "bootstrap_status", "clear_profile", "session_status", "session_refresh", "session_retry", "session_profile", "session_logout", "session_abort_login", "session_self_test", "session_staging_self_test", "session_backend_self_test":
		if string(r.Params) != "{}" {
			var p map[string]json.RawMessage
			if json.Unmarshal(r.Params, &p) != nil || p == nil || len(p) != 0 {
				return r, ErrRequest
			}
		}
	case "install_trust", "rotate_root", "install_profile", "install_bootstrap":
		if envelope.ExactMembers(r.Params, "envelope") != nil {
			return r, ErrRequest
		}
	case "start":
		if envelope.ExactMembers(r.Params, "endpoint_id") != nil {
			return r, ErrRequest
		}
		var p struct {
			ID string `json:"endpoint_id"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || len(p.ID) < 1 || len(p.ID) > 64 {
			return r, ErrRequest
		}
	case "fetch":
		if _, err := fetch.ParseParams(r.Params); err != nil {
			return r, ErrRequest
		}
	case "session_login":
		var p struct {
			Grant        string `json:"grant"`
			Subscription string `json:"subscription_id"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "grant", "subscription_id") != nil || len(p.Grant) != 43 || len(p.Subscription) < 1 || len(p.Subscription) > 64 {
			return r, ErrRequest
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: "lab_login", Grant: p.Grant, Subscription: p.Subscription, Idempotency: "abcdefghijklmnop"})
		if _, e := fetch.ParseMobile(encoded); e != nil {
			return r, ErrRequest
		}
	case "session_staging_login", "session_password_login":
		var p struct {
			Email        string `json:"email"`
			Password     string `json:"password"`
			Subscription string `json:"subscription_id"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "email", "password", "subscription_id") != nil {
			return r, ErrRequest
		}
		operation := "staging_login"
		if r.Op == "session_password_login" {
			operation = "password_login"
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: operation, Email: p.Email, Password: p.Password, Subscription: p.Subscription, Idempotency: "abcdefghijklmnop"})
		if _, e := fetch.ParseMobile(encoded); e != nil {
			return r, ErrRequest
		}
	case "session_staging_ca", "session_backend_ca":
		var p struct {
			Certificate string `json:"certificate"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "certificate") != nil || len(p.Certificate) < 64 || len(p.Certificate) > 8192 {
			return r, ErrRequest
		}
	case "session_restart_prepare", "session_restart_verify":
		var p struct {
			Checkpoint string `json:"checkpoint"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "checkpoint") != nil || len(p.Checkpoint) != 32 {
			return r, ErrRequest
		}
		for _, c := range p.Checkpoint {
			if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
				return r, ErrRequest
			}
		}
	case "fetch_status", "cancel_fetch", "session_job_status", "cancel_session":
		var p struct {
			JobID string `json:"job_id"`
		}
		if envelope.ExactMembers(r.Params, "job_id") != nil || envelope.DecodeStrict(r.Params, &p) != nil || len(p.JobID) < 1 || len(p.JobID) > 64 {
			return r, ErrRequest
		}
		for _, c := range p.JobID {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return r, ErrRequest
			}
		}
	default:
		return r, ErrRequest
	}
	return r, nil
}
func now(c Clock, s Sample) (int64, error) {
	if s.Wall <= 0 || s.Wall > 253402300799 || s.Elapsed < 0 || s.Boot < 0 {
		return 0, ErrClock
	}
	if c == (Clock{}) {
		return s.Wall, nil
	}
	if c.Unix <= 0 || c.Unix > 253402300799 || c.Elapsed < 0 || c.Boot < 0 || c.Floor < c.Unix || c.Floor > 253402300799 {
		return 0, ErrClock
	}
	n := s.Wall
	if s.Boot == c.Boot {
		if s.Elapsed < c.Elapsed {
			return 0, ErrClock
		}
		delta := (s.Elapsed - c.Elapsed) / 1000
		if delta > 253402300799-c.Unix {
			return 0, ErrClock
		}
		n = c.Unix + delta
	}
	if n < c.Floor {
		return 0, ErrClock
	}
	return n, nil
}
func advance(c Clock, s Sample, n int64) Clock {
	elapsed := s.Elapsed
	if c.Unix > 0 && c.Boot == s.Boot && s.Elapsed >= c.Elapsed {
		delta := (s.Elapsed - c.Elapsed) / 1000
		if n == c.Unix+delta {
			// Retain fractional milliseconds. Re-anchoring to every sample loses
			// them and frequent status polling can freeze the trusted clock.
			elapsed = c.Elapsed + delta*1000
		}
	}
	return Clock{n, elapsed, s.Boot, n}
}
func read(raw []byte, pin trust.Root) (State, map[uint64]trust.Root, error) {
	s := State{V: 1, Roots: []Accepted{}, Checkpoints: []envelope.Checkpoint{}}
	if len(raw) > MaxStateBytes || pin.Validate() != nil {
		return s, nil, ErrState
	}
	if len(raw) > 0 && (envelope.DecodeStrict(raw, &s) != nil || s.V != 1 || len(s.Roots) > 32 || len(s.Checkpoints) > 32) {
		return s, nil, ErrState
	}
	if s.Recovery != nil && (len(s.Recovery.EndpointID) < 1 || len(s.Recovery.EndpointID) > 64) {
		return s, nil, ErrState
	}
	roots := map[uint64]trust.Root{pin.Version: pin}
	current := pin
	for _, record := range s.Roots {
		next, e := trust.Rotate(record.Raw, current, time.Unix(record.At, 0))
		if e != nil || record.At <= 0 {
			return s, nil, ErrState
		}
		roots[next.Version] = next
		current = next
	}
	for i, cp := range s.Checkpoints {
		if (cp.Kind != envelope.Profile && cp.Kind != envelope.Bootstrap) || cp.Epoch == 0 || cp.Sequence == 0 || cp.Epoch > envelope.MaxSequence || cp.Sequence > envelope.MaxSequence {
			return s, nil, ErrState
		}
		for j := 0; j < i; j++ {
			if s.Checkpoints[j].Scope == cp.Scope && s.Checkpoints[j].Kind == cp.Kind {
				return s, nil, ErrState
			}
		}
	}
	if s.Delegation != nil {
		if _, _, e := trustAt(*s.Delegation, roots, s.Delegation.At); e != nil {
			return s, nil, ErrState
		}
	}
	return s, roots, nil
}
func trustAt(record Accepted, roots map[uint64]trust.Root, at int64) (trust.Delegation, [32]byte, error) {
	// Root version is a lookup hint only; Verify authenticates the signed payload.
	var w struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(record.Raw, &w) != nil {
		return trust.Delegation{}, [32]byte{}, trust.ErrTrust
	}
	p, e := envelope.DecodeBase64(w.Payload)
	if e != nil {
		return trust.Delegation{}, [32]byte{}, e
	}
	var hint struct {
		RootVersion uint64 `json:"root_version"`
	}
	if json.Unmarshal(p, &hint) != nil {
		return trust.Delegation{}, [32]byte{}, trust.ErrTrust
	}
	r, ok := roots[hint.RootVersion]
	if !ok {
		return trust.Delegation{}, [32]byte{}, trust.ErrTrust
	}
	return trust.Verify(record.Raw, r, time.Unix(at, 0))
}
func verifyProfile(raw []byte, d trust.Delegation, scope envelope.Scope, at int64) (envelope.Object, profile.Bundle, error) {
	o, e := verifyObject(raw, d, scope, at, envelope.Profile)
	if e != nil {
		return o, profile.Bundle{}, e
	}
	b, e := profile.DecodeBundle(o)
	return o, b, e
}
func verifyObject(raw []byte, d trust.Delegation, scope envelope.Scope, at int64, kind string) (envelope.Object, error) {
	var w struct {
		Signatures []struct {
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	}
	if json.Unmarshal(raw, &w) != nil || len(w.Signatures) != 1 {
		return envelope.Object{}, envelope.ErrFormat
	}
	a, e := d.Authority(w.Signatures[0].KeyID, kind)
	if e != nil {
		return envelope.Object{}, e
	}
	return envelope.Verify(raw, a, scope, time.Unix(at, 0))
}
func checkpoint(s State, kind string, scope envelope.Scope) (envelope.Checkpoint, int) {
	for i, c := range s.Checkpoints {
		if c.Scope == scope && c.Kind == kind {
			return c, i
		}
	}
	return envelope.Checkpoint{}, -1
}
func verifiedCached(s State, roots map[uint64]trust.Root, scope envelope.Scope, n int64) (profile.Bundle, error) {
	if s.Profile == nil {
		return profile.Bundle{}, ErrMissing
	}
	saved := s.Profile
	d, _, e := trustAt(saved.Trust, roots, saved.Accepted.At)
	if e != nil {
		return profile.Bundle{}, ErrState
	}
	o, b, e := verifyProfile(saved.Raw, d, scope, saved.At)
	if e != nil {
		return b, e
	}
	cp, _ := checkpoint(s, envelope.Profile, scope)
	if cp != o.Checkpoint() || saved.FreshAt != saved.At || saved.At <= 0 || saved.At > n {
		return b, ErrState
	}
	return b, nil
}
func cached(s State, roots map[uint64]trust.Root, scope envelope.Scope, n int64) (profile.Bundle, error) {
	b, e := verifiedCached(s, roots, scope, n)
	if e != nil {
		return b, e
	}
	if s.Delegation == nil {
		return b, ErrState
	}
	latest, _, e := trustAt(*s.Delegation, roots, s.Delegation.At)
	if e != nil {
		return b, ErrState
	}
	var signed struct {
		Signatures []struct {
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	}
	_ = json.Unmarshal(s.Profile.Raw, &signed)
	for _, id := range latest.Revoked {
		if id == signed.Signatures[0].KeyID {
			return b, trust.ErrTrust
		}
	}
	if n >= b.OfflineUntil || n >= b.EntitlementUntil {
		return b, envelope.ErrTime
	}
	return b, nil
}
func Apply(stateRaw, requestRaw []byte, pin trust.Root, scope envelope.Scope, sample Sample) (Result, error) {
	r, e := ParseRequest(requestRaw)
	if e != nil {
		return Result{}, e
	}
	s, roots, e := read(stateRaw, pin)
	if e != nil {
		return Result{}, e
	}
	n, e := now(s.Clock, sample)
	// Stopping must remain possible with expired access or an untrusted clock.
	// This operation never advances the clock or discards rollback checkpoints.
	if e != nil && r.Op != "stop" {
		return Result{}, e
	}
	result := Result{Response: Reply{2, r.ID, "OK", nil}}
	mutated := false
	var input struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	_ = json.Unmarshal(r.Params, &input)
	current := roots[pin.Version+uint64(len(s.Roots))]
	switch r.Op {
	case "stop":
		if s.Recovery != nil {
			s.Recovery.Desired = false
		}
	case "rotate_root":
		next, err := trust.Rotate(input.Envelope, current, time.Unix(n, 0))
		if err != nil {
			return Result{}, err
		}
		if len(s.Roots) >= 32 {
			return Result{}, ErrState
		}
		s.Roots = append(s.Roots, Accepted{input.Envelope, n})
		result.Response.Data = map[string]any{"root_version": next.Version}
		mutated = true
	case "install_trust":
		d, digest, err := trust.Verify(input.Envelope, current, time.Unix(n, 0))
		if err != nil {
			return Result{}, err
		}
		if s.Delegation != nil {
			old, oldDigest, err := trustAt(*s.Delegation, roots, s.Delegation.At)
			if err != nil {
				return Result{}, ErrState
			}
			if d.Version < old.Version || d.Version == old.Version && digest != oldDigest {
				return Result{}, envelope.ErrRollback
			}
			if d.Version == old.Version {
				result.Response.Code = "UNCHANGED"
				break
			}
			for _, id := range old.Revoked {
				found := false
				for _, nextID := range d.Revoked {
					if id == nextID {
						found = true
					}
				}
				if !found {
					return Result{}, trust.ErrTrust
				}
			}
		}
		s.Delegation = &Accepted{input.Envelope, n}
		mutated = true
	case "install_profile":
		if s.Delegation == nil {
			return Result{}, trust.ErrTrust
		}
		d, _, err := trustAt(*s.Delegation, roots, n)
		if err != nil || d.RootVersion != current.Version {
			return Result{}, trust.ErrTrust
		}
		o, bundle, err := verifyProfile(input.Envelope, d, scope, n)
		if err != nil {
			return Result{}, err
		}
		cp, index := checkpoint(s, envelope.Profile, scope)
		changed, err := o.Compare(cp)
		if err != nil {
			return Result{}, err
		}
		if !changed && s.Profile != nil {
			oldD, _, err := trustAt(s.Profile.Trust, roots, s.Profile.At)
			if err != nil {
				return Result{}, ErrState
			}
			old, _, err := verifyProfile(s.Profile.Raw, oldD, scope, s.Profile.At)
			if err != nil || old.Checkpoint() != cp {
				return Result{}, ErrState
			}
			result.Response.Code = "UNCHANGED"
			break
		}
		if !changed {
			return Result{}, envelope.ErrRollback
		}
		if index < 0 {
			if len(s.Checkpoints) >= 32 {
				return Result{}, ErrState
			}
			s.Checkpoints = append(s.Checkpoints, o.Checkpoint())
		} else {
			s.Checkpoints[index] = o.Checkpoint()
		}
		s.Profile = &SavedProfile{Accepted{input.Envelope, n}, *s.Delegation, n}
		if s.Recovery != nil {
			present := false
			for _, endpoint := range bundle.Endpoints {
				if endpoint.ID == s.Recovery.EndpointID {
					present = true
					break
				}
			}
			if !present {
				s.Recovery.EndpointID = bundle.Endpoints[0].ID
			}
		}
		mutated = true
	case "start", "profile_status":
		b, err := cached(s, roots, scope, n)
		if err != nil {
			return Result{}, err
		}
		ids := []string{}
		for _, endpoint := range b.Endpoints {
			ids = append(ids, endpoint.ID)
		}
		var selected any
		desired := false
		if s.Recovery != nil {
			selected = s.Recovery.EndpointID
			desired = s.Recovery.Desired
		}
		result.Response.Data = map[string]any{"endpoint_ids": ids, "offline_until": b.OfflineUntil, "refresh_due": n >= b.RefreshAfter, "fresh_at": s.Profile.FreshAt, "recovery_endpoint": selected, "recovery_desired": desired}
		if r.Op == "start" {
			var p struct {
				ID string `json:"endpoint_id"`
			}
			_ = json.Unmarshal(r.Params, &p)
			result.Config, result.Node, err = b.Compose(p.ID, time.Unix(n, 0))
			if err != nil {
				return Result{}, err
			}
			s.Recovery = &Recovery{p.ID, true}
			mutated = true
		}
	case "clear_profile":
		s.Profile = nil
		s.Recovery = nil
		mutated = true
	case "install_bootstrap":
		if s.Delegation == nil {
			return Result{}, trust.ErrTrust
		}
		d, _, err := trustAt(*s.Delegation, roots, n)
		if err != nil || d.RootVersion != current.Version {
			return Result{}, trust.ErrTrust
		}
		o, err := verifyObject(input.Envelope, d, envelope.Scope{}, n, envelope.Bootstrap)
		if err != nil {
			return Result{}, err
		}
		manifest, err := fetch.DecodeManifest(o)
		if err != nil {
			return Result{}, err
		}
		digest, err := fetch.IdentityDigest(manifest)
		if err != nil || d.APIIdentityDigest == "" || digest != d.APIIdentityDigest {
			return Result{}, trust.ErrTrust
		}
		cp, index := checkpoint(s, envelope.Bootstrap, envelope.Scope{})
		changed, err := o.Compare(cp)
		if err != nil {
			return Result{}, err
		}
		if !changed {
			if s.Bootstrap == nil || s.Bootstrap.FreshAt != s.Bootstrap.At {
				return Result{}, ErrState
			}
			old, err := cachedBootstrap(s, roots, n)
			if err != nil || len(old.Edges) == 0 {
				return Result{}, ErrState
			}
			result.Response.Code = "UNCHANGED"
			break
		}
		if index < 0 {
			if len(s.Checkpoints) >= 32 {
				return Result{}, ErrState
			}
			s.Checkpoints = append(s.Checkpoints, o.Checkpoint())
		} else {
			s.Checkpoints[index] = o.Checkpoint()
		}
		s.Bootstrap = &SavedProfile{Accepted{input.Envelope, n}, *s.Delegation, n}
		mutated = true
	case "bootstrap_status":
		m, err := cachedBootstrap(s, roots, n)
		if err != nil {
			return Result{}, err
		}
		ids := []string{}
		for _, edge := range m.Edges {
			ids = append(ids, edge.ID)
		}
		result.Response.Data = map[string]any{"edge_ids": ids, "fresh_at": s.Bootstrap.FreshAt}
	default:
		return Result{}, ErrRequest
	}
	if mutated {
		s.Clock = advance(s.Clock, sample, n)
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > MaxStateBytes {
		return Result{}, ErrState
	}
	result.State = raw
	return result, nil
}
func Code(err error) string {
	switch {
	case errors.Is(err, ErrClock):
		return "CLOCK_REQUIRES_SYNC"
	case errors.Is(err, ErrMissing):
		return "NO_SAVED_PROFILE"
	case errors.Is(err, envelope.ErrRollback):
		return "ROLLBACK_REJECTED"
	case errors.Is(err, envelope.ErrTime):
		return "PROFILE_TIME_INVALID"
	case errors.Is(err, trust.ErrTrust):
		return "TRUST_REJECTED"
	case errors.Is(err, envelope.ErrSignature):
		return "SIGNATURE_REJECTED"
	case errors.Is(err, envelope.ErrScope):
		return "SCOPE_REJECTED"
	case errors.Is(err, ErrState):
		return "CACHE_INVALID"
	case errors.Is(err, fetch.ErrPolicy):
		return "FETCH_POLICY_REJECTED"
	default:
		return "INVALID_REQUEST"
	}
}

// ScopeTag is authenticated as AAD by the platform serializer. The digest binds
// every checkpoint scope without writing account aliases in a plaintext header.
func ScopeTag(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		sum := sha256.Sum256([]byte("netode-empty-state-v1"))
		return sum[:], nil
	}
	var s State
	if len(raw) > MaxStateBytes || envelope.DecodeStrict(raw, &s) != nil || s.V != 1 {
		return nil, ErrState
	}
	scopes := []envelope.Scope{}
	for _, c := range s.Checkpoints {
		scopes = append(scopes, c.Scope)
	}
	encoded, _ := json.Marshal(scopes)
	sum := sha256.Sum256(encoded)
	return sum[:], nil
}
