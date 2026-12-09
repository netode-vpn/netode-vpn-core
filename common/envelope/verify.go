// Package envelope verifies delegated online objects. It does not load trust
// roots, change a profile, persist rollback state, or open network listeners.
package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const (
	MaxEnvelopeBytes = 256 * 1024
	MaxPayloadBytes  = 128 * 1024
	MaxSequence      = uint64(1<<53 - 1)
	Profile          = "profile"
	Bootstrap        = "bootstrap"
	RoutingPreset    = "routing-preset"
	Update           = "update"
	UpdatePolicy     = "update-policy"
)

var (
	ErrFormat    = errors.New("invalid signed object format")
	ErrSignature = errors.New("invalid signed object signature")
	ErrAuthority = errors.New("signer is not authorized")
	ErrScope     = errors.New("signed object scope mismatch")
	ErrTime      = errors.New("signed object time is not valid")
	ErrRollback  = errors.New("signed object rollback or equivocation")
)

type Scope struct {
	AccountScope        string `json:"account_scope"`
	DeviceKeyThumbprint string `json:"device_key_thumbprint"`
	ProfileVariant      string `json:"profile_variant"`
}

// Authority must come from already authenticated root/delegation metadata.
// Never construct it from an envelope, a relay response, or a downloaded key.
type Authority struct {
	KeyID       string
	Kind        string
	Epoch       uint64
	MaxSequence uint64
	PublicKey   ed25519.PublicKey
	NotBefore   time.Time
	NotAfter    time.Time
}

type signedEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []wireSignature `json:"signatures"`
}

type wireSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type metadata struct {
	Version   int             `json:"v"`
	Kind      string          `json:"type"`
	KeyID     string          `json:"kid"`
	Algorithm string          `json:"alg"`
	Epoch     uint64          `json:"epoch"`
	Sequence  uint64          `json:"seq"`
	IssuedAt  int64           `json:"issued_at"`
	ExpiresAt int64           `json:"expires_at"`
	Scope     Scope           `json:"scope"`
	Data      json.RawMessage `json:"data"`
}

// Object is an authenticated candidate, not an applied or cached profile.
// Checkpoint comparison and profile installation must share one transaction.
type Object struct {
	meta   metadata
	digest [sha256.Size]byte
}

func (o Object) Data() []byte { return bytes.Clone(o.meta.Data) }

func (o Object) Checkpoint() Checkpoint {
	return Checkpoint{o.meta.Kind, o.meta.Scope, o.meta.Epoch, o.meta.Sequence, o.digest}
}

func (o Object) ExpiresAt() time.Time { return time.Unix(o.meta.ExpiresAt, 0).UTC() }
func (o Object) IssuedAt() time.Time  { return time.Unix(o.meta.IssuedAt, 0).UTC() }

// PAE exposes the same exact framing for root/delegation domain-separated types.
func PAE(kind string, payload []byte) []byte    { return preAuthEncoding(kind, payload) }
func DecodeBase64(value string) ([]byte, error) { return decodeBase64(value) }

// Verify checks a fresh object against one delegated Ed25519 authority and the
// current session scope. now must come from the application's trusted clock.
// Expired objects are rejected here; last-known-good cache policy is separate.
func Verify(raw []byte, authority Authority, scope Scope, now time.Time) (Object, error) {
	fail := func(err error) (Object, error) { return Object{}, err }
	if len(raw) == 0 || len(raw) > MaxEnvelopeBytes {
		return fail(ErrFormat)
	}
	if !validKind(authority.Kind) || !identifier(authority.KeyID) || authority.Epoch == 0 ||
		authority.Epoch > MaxSequence || authority.MaxSequence == 0 || authority.MaxSequence > MaxSequence ||
		len(authority.PublicKey) != ed25519.PublicKeySize || authority.NotBefore.IsZero() ||
		!authority.NotBefore.Before(authority.NotAfter) {
		return fail(ErrAuthority)
	}
	if !validScope(authority.Kind, scope) {
		return fail(ErrScope)
	}
	if now.IsZero() || now.Before(authority.NotBefore) || !now.Before(authority.NotAfter) {
		return fail(ErrTime)
	}
	var env signedEnvelope
	if decodeStrict(raw, &env) != nil || exactMembers(raw, "payloadType", "payload", "signatures") != nil ||
		env.PayloadType != payloadType(authority.Kind) || len(env.Signatures) != 1 {
		return fail(ErrFormat)
	}
	var rawFields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &rawFields)
	var signatures []json.RawMessage
	_ = json.Unmarshal(rawFields["signatures"], &signatures)
	if exactMembers(signatures[0], "keyid", "sig") != nil || env.Signatures[0].KeyID != authority.KeyID {
		return fail(ErrAuthority)
	}
	payload, err := decodeBase64(env.Payload)
	if err != nil || len(payload) == 0 || len(payload) > MaxPayloadBytes {
		return fail(ErrFormat)
	}
	sig, err := decodeBase64(env.Signatures[0].Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fail(ErrSignature)
	}
	message := preAuthEncoding(env.PayloadType, payload)
	if !ed25519.Verify(authority.PublicKey, message, sig) {
		return fail(ErrSignature)
	}
	// Parse precisely the bytes that were verified, never re-extract a payload.
	var meta metadata
	if decodeStrict(payload, &meta) != nil ||
		exactMembers(payload, "v", "type", "kid", "alg", "epoch", "seq", "issued_at", "expires_at", "scope", "data") != nil {
		return fail(ErrFormat)
	}
	_ = json.Unmarshal(payload, &rawFields)
	if exactMembers(rawFields["scope"], "account_scope", "device_key_thumbprint", "profile_variant") != nil ||
		len(bytes.TrimSpace(meta.Data)) == 0 || bytes.TrimSpace(meta.Data)[0] != '{' {
		return fail(ErrFormat)
	}
	if meta.Version != 1 || meta.Kind != authority.Kind || meta.Algorithm != "Ed25519" ||
		meta.KeyID != authority.KeyID || meta.Epoch != authority.Epoch || meta.Sequence == 0 || meta.Sequence > authority.MaxSequence {
		return fail(ErrAuthority)
	}
	if meta.Scope != scope {
		return fail(ErrScope)
	}
	issued := time.Unix(meta.IssuedAt, 0)
	expires := time.Unix(meta.ExpiresAt, 0)
	if meta.IssuedAt <= 0 || meta.ExpiresAt <= meta.IssuedAt || issued.Before(authority.NotBefore) ||
		issued.After(now) || expires.After(authority.NotAfter) || !now.Before(expires) {
		return fail(ErrTime)
	}
	return Object{meta: meta, digest: sha256.Sum256(message)}, nil
}

func payloadType(kind string) string { return "application/vnd.netode." + kind + ".v1+json" }

func validKind(kind string) bool {
	return kind == Profile || kind == Bootstrap || kind == RoutingPreset || kind == Update || kind == UpdatePolicy
}

func validScope(kind string, scope Scope) bool {
	if kind != Profile && validKind(kind) {
		return scope == (Scope{})
	}
	thumbprint, err := base64.RawURLEncoding.Strict().DecodeString(scope.DeviceKeyThumbprint)
	return identifier(scope.AccountScope) && identifier(scope.ProfileVariant) && err == nil && len(thumbprint) == sha256.Size
}

func identifier(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, c := range []byte(value) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}

func decodeBase64(value string) ([]byte, error) {
	// DSSE allows both standard and URL-safe base64. Reject line breaks rather
	// than accepting the extra forms silently allowed by encoding/base64.
	if bytes.ContainsAny([]byte(value), "\r\n\t ") {
		return nil, ErrFormat
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding.Strict(), base64.URLEncoding.Strict(),
		base64.RawStdEncoding.Strict(), base64.RawURLEncoding.Strict(),
	} {
		if decoded, err := enc.DecodeString(value); err == nil {
			return decoded, nil
		}
	}
	return nil, ErrFormat
}

// preAuthEncoding is the exact DSSE v1 PAE, with lengths in bytes, not runes.
func preAuthEncoding(kind string, payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %s %s %s ", strconv.Itoa(len(kind)), kind, strconv.Itoa(len(payload)))), payload...)
}
