// Package trust verifies root rotations and root-authorized online delegations.
// The first Root must be pinned by the application, never taken from a request.
package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/envelope"
	"time"
)

const RootType = "application/vnd.netode.root.v1+json"
const DelegationType = "application/vnd.netode.delegation.v1+json"

var ErrTrust = errors.New("invalid root or delegation")

type Key struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
}
type Root struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	Version   uint64 `json:"version"`
	ExpiresAt int64  `json:"expires_at"`
	Threshold int    `json:"threshold"`
	Keys      []Key  `json:"keys"`
}
type Role struct {
	KeyID       string `json:"kid"`
	Kind        string `json:"type"`
	Epoch       uint64 `json:"epoch"`
	MaxSequence uint64 `json:"max_seq"`
	PublicKey   string `json:"public_key"`
	NotBefore   int64  `json:"not_before"`
	NotAfter    int64  `json:"not_after"`
}
type Delegation struct {
	V                 int      `json:"v"`
	Type              string   `json:"type"`
	Version           uint64   `json:"version"`
	RootVersion       uint64   `json:"root_version"`
	IssuedAt          int64    `json:"issued_at"`
	ExpiresAt         int64    `json:"expires_at"`
	Roles             []Role   `json:"roles"`
	Revoked           []string `json:"revoked"`
	APIIdentityDigest string   `json:"api_identity_sha256,omitempty"`
}
type wire struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}
type signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

func identifier(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}
func public(s string) (ed25519.PublicKey, error) {
	b, e := envelope.DecodeBase64(s)
	if e != nil || len(b) != 32 {
		return nil, ErrTrust
	}
	return ed25519.PublicKey(b), nil
}
func (r Root) Validate() error {
	if r.V != 1 || r.Type != "root" || r.Version == 0 || r.Version > envelope.MaxSequence || r.ExpiresAt <= 0 || r.ExpiresAt > 253402300799 || len(r.Keys) < 1 || len(r.Keys) > 8 || r.Threshold < 1 || r.Threshold > len(r.Keys) {
		return ErrTrust
	}
	ids := map[string]bool{}
	pubs := map[string]bool{}
	for _, k := range r.Keys {
		p, e := public(k.PublicKey)
		if e != nil || !identifier(k.ID) || ids[k.ID] || pubs[string(p)] {
			return ErrTrust
		}
		ids[k.ID] = true
		pubs[string(p)] = true
	}
	return nil
}
func DecodeRoot(raw []byte) (Root, error) {
	var r Root
	if envelope.DecodeStrict(raw, &r) != nil || envelope.ExactMembers(raw, "v", "type", "version", "expires_at", "threshold", "keys") != nil {
		return r, ErrTrust
	}
	var fields struct {
		Keys []json.RawMessage `json:"keys"`
	}
	_ = json.Unmarshal(raw, &fields)
	for _, k := range fields.Keys {
		if envelope.ExactMembers(k, "id", "public_key") != nil {
			return r, ErrTrust
		}
	}
	return r, r.Validate()
}
func decode(raw []byte, kind string) (wire, []byte, error) {
	var w wire
	if len(raw) == 0 || len(raw) > envelope.MaxEnvelopeBytes || envelope.DecodeStrict(raw, &w) != nil || envelope.ExactMembers(raw, "payloadType", "payload", "signatures") != nil || w.PayloadType != kind || len(w.Signatures) < 1 || len(w.Signatures) > 16 {
		return w, nil, ErrTrust
	}
	var fields struct {
		Signatures []json.RawMessage `json:"signatures"`
	}
	_ = json.Unmarshal(raw, &fields)
	seen := map[string]bool{}
	for i, s := range w.Signatures {
		if envelope.ExactMembers(fields.Signatures[i], "keyid", "sig") != nil || !identifier(s.KeyID) || seen[s.KeyID] {
			return w, nil, ErrTrust
		}
		seen[s.KeyID] = true
	}
	p, e := envelope.DecodeBase64(w.Payload)
	if e != nil || len(p) == 0 || len(p) > envelope.MaxPayloadBytes {
		return w, nil, ErrTrust
	}
	return w, p, nil
}
func threshold(w wire, p []byte, r Root) error {
	if r.Validate() != nil {
		return ErrTrust
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range r.Keys {
		keys[k.ID], _ = public(k.PublicKey)
	}
	count := 0
	for _, s := range w.Signatures {
		sig, e := envelope.DecodeBase64(s.Sig)
		if e != nil || len(sig) != 64 {
			return ErrTrust
		}
		if key, ok := keys[s.KeyID]; ok && ed25519.Verify(key, envelope.PAE(w.PayloadType, p), sig) {
			count++
		}
	}
	if count < r.Threshold {
		return ErrTrust
	}
	return nil
}

// Rotation requires the next sequential version and thresholds of BOTH roots.
func Rotate(raw []byte, old Root, now time.Time) (Root, error) {
	w, p, e := decode(raw, RootType)
	if e != nil {
		return Root{}, e
	}
	next, e := DecodeRoot(p)
	if e != nil || now.IsZero() || next.Version != old.Version+1 || !now.Before(time.Unix(next.ExpiresAt, 0)) || threshold(w, p, old) != nil || threshold(w, p, next) != nil {
		return Root{}, ErrTrust
	}
	return next, nil
}
func Verify(raw []byte, root Root, now time.Time) (Delegation, [32]byte, error) {
	fail := func() (Delegation, [32]byte, error) { return Delegation{}, [32]byte{}, ErrTrust }
	w, p, e := decode(raw, DelegationType)
	if e != nil || now.IsZero() || !now.Before(time.Unix(root.ExpiresAt, 0)) || threshold(w, p, root) != nil {
		return fail()
	}
	var d Delegation
	members := []string{"v", "type", "version", "root_version", "issued_at", "expires_at", "roles", "revoked"}
	var memberMap map[string]json.RawMessage
	_ = json.Unmarshal(p, &memberMap)
	if _, present := memberMap["api_identity_sha256"]; present {
		members = append(members, "api_identity_sha256")
		var value string
		if json.Unmarshal(memberMap["api_identity_sha256"], &value) != nil {
			return fail()
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil || len(decoded) != 32 {
			return fail()
		}
	}
	if envelope.DecodeStrict(p, &d) != nil || envelope.ExactMembers(p, members...) != nil || d.V != 1 || d.Type != "delegation" || d.RootVersion != root.Version || d.Version == 0 || d.Version > envelope.MaxSequence || d.IssuedAt <= 0 || d.IssuedAt > now.Unix() || d.ExpiresAt <= now.Unix() || d.ExpiresAt > root.ExpiresAt || d.ExpiresAt <= d.IssuedAt || len(d.Roles) < 1 || len(d.Roles) > 8 || len(d.Revoked) > 64 {
		return fail()
	}
	var fields struct {
		Roles []json.RawMessage `json:"roles"`
	}
	_ = json.Unmarshal(p, &fields)
	seen := map[string]bool{}
	roleByKey := map[string]string{}
	for i, r := range d.Roles {
		if envelope.ExactMembers(fields.Roles[i], "kid", "type", "epoch", "max_seq", "public_key", "not_before", "not_after") != nil || !identifier(r.KeyID) || seen[r.KeyID] || (r.Kind != envelope.Profile && r.Kind != envelope.Bootstrap && !isolatedRole(r.Kind)) || r.Epoch == 0 || r.Epoch > envelope.MaxSequence || r.MaxSequence == 0 || r.MaxSequence > envelope.MaxSequence || r.NotBefore < d.IssuedAt || r.NotAfter > d.ExpiresAt || r.NotAfter <= r.NotBefore || r.NotAfter-r.NotBefore > 90*86400 {
			return fail()
		}
		key, err := public(r.PublicKey)
		if err != nil {
			return fail()
		}
		priorKind := roleByKey[string(key)]
		if priorKind != "" && priorKind != r.Kind && (isolatedRole(priorKind) || isolatedRole(r.Kind)) {
			return fail()
		}
		roleByKey[string(key)] = r.Kind
		for _, k := range root.Keys {
			rk, _ := public(k.PublicKey)
			if string(key) == string(rk) {
				return fail()
			}
		}
		seen[r.KeyID] = true
	}
	revoked := map[string]bool{}
	for _, id := range d.Revoked {
		if !identifier(id) || revoked[id] || seen[id] {
			return fail()
		}
		revoked[id] = true
	}
	return d, sha256.Sum256(envelope.PAE(w.PayloadType, p)), nil
}
func isolatedRole(kind string) bool {
	return kind == envelope.RoutingPreset || kind == envelope.Update || kind == envelope.UpdatePolicy
}
func (d Delegation) Authority(id, kind string) (envelope.Authority, error) {
	for _, r := range d.Roles {
		if r.KeyID == id && r.Kind == kind {
			p, e := public(r.PublicKey)
			if e != nil {
				return envelope.Authority{}, e
			}
			return envelope.Authority{KeyID: r.KeyID, Kind: r.Kind, Epoch: r.Epoch, MaxSequence: r.MaxSequence, PublicKey: p, NotBefore: time.Unix(r.NotBefore, 0), NotAfter: time.Unix(r.NotAfter, 0)}, nil
		}
	}
	return envelope.Authority{}, ErrTrust
}
