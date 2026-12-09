// Package metadatafeed publishes public metadata without account/DB/VPN credentials.
package metadatafeed

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/trust"
	"time"
)

var ErrPolicy = errors.New("METADATA_PUBLICATION_REJECTED")

type Config struct {
	V             int               `json:"v"`
	Root          trust.Root        `json:"root"`
	Roots         []json.RawMessage `json:"roots"`
	Delegation    json.RawMessage   `json:"delegation"`
	Manifest      fetch.Manifest    `json:"manifest"`
	KeyID         string            `json:"kid"`
	TTL           int64             `json:"ttl_seconds"`
	Interval      int64             `json:"interval_seconds"`
	RoutingPreset json.RawMessage   `json:"routing_preset,omitempty"`
}
type Counter struct {
	V         int    `json:"v"`
	KeyID     string `json:"kid"`
	PublicKey string `json:"public_key"`
	Epoch     uint64 `json:"epoch"`
	Sequence  uint64 `json:"sequence"`
	IssuedAt  int64  `json:"issued_at"`
}

func DecodeConfig(raw []byte) (Config, error) {
	var c Config
	if len(raw) > cache.MaxMetadataBytes || envelope.DecodeStrict(raw, &c) != nil ||
		c.V != 1 ||
		c.Roots == nil || len(c.Roots) > 32 || c.TTL < 3600 || c.TTL > 86400 || c.Interval < 300 || c.Interval > c.TTL/2 {
		return c, ErrPolicy
	}
	members := []string{"v", "root", "roots", "delegation", "manifest", "kid", "ttl_seconds", "interval_seconds"}
	if len(c.RoutingPreset) != 0 {
		members = append(members, "routing_preset")
	}
	if envelope.ExactMembers(raw, members...) != nil {
		return c, ErrPolicy
	}
	return c, nil
}

func authority(c Config, key ed25519.PrivateKey, now time.Time) (trust.Delegation, envelope.Authority, error) {
	raw, _ := json.Marshal(c)
	if _, err := DecodeConfig(raw); err != nil {
		return trust.Delegation{}, envelope.Authority{}, ErrPolicy
	}
	if len(key) != ed25519.PrivateKeySize || c.Root.Validate() != nil || now.IsZero() {
		return trust.Delegation{}, envelope.Authority{}, ErrPolicy
	}
	root := c.Root
	for _, raw := range c.Roots {
		next, e := trust.Rotate(raw, root, now)
		if e != nil {
			return trust.Delegation{}, envelope.Authority{}, ErrPolicy
		}
		root = next
	}
	d, _, err := trust.Verify(c.Delegation, root, now)
	if err != nil {
		return d, envelope.Authority{}, ErrPolicy
	}
	a, err := d.Authority(c.KeyID, envelope.Bootstrap)
	if err != nil || !a.PublicKey.Equal(key.Public()) {
		return d, a, ErrPolicy
	}
	digest, err := fetch.IdentityDigest(c.Manifest)
	if err != nil || digest != d.APIIdentityDigest || fetch.ValidateMobileRealm("production", "metadata", c.Manifest.Edges) != nil {
		return d, a, ErrPolicy
	}
	// Decode through the same strict manifest reader as the client before publication.
	if c.Manifest.V != 1 || len(c.Manifest.Edges) < 1 || len(c.Manifest.Edges) > 8 {
		return d, a, ErrPolicy
	}
	return d, a, nil
}

func Initialize(c Config, key ed25519.PrivateKey, now time.Time) (Counter, error) {
	_, a, err := authority(c, key, now)
	if err != nil {
		return Counter{}, err
	}
	return Counter{V: 1, KeyID: a.KeyID, PublicKey: base64.RawURLEncoding.EncodeToString(a.PublicKey), Epoch: a.Epoch}, nil
}

// Generate advances a durable counter BEFORE publication. The caller must save
// next first and fsync before atomically replacing the public bundle. Gaps are safe.
func Generate(c Config, key ed25519.PrivateKey, prior Counter, now time.Time) ([]byte, Counter, error) {
	d, a, err := authority(c, key, now)
	if err != nil {
		return nil, Counter{}, err
	}
	if prior.V != 1 || prior.KeyID != a.KeyID || prior.PublicKey != base64.RawURLEncoding.EncodeToString(a.PublicKey) || prior.Epoch != a.Epoch || prior.Sequence >= a.MaxSequence || prior.IssuedAt > now.Unix() {
		return nil, Counter{}, ErrPolicy
	}
	expires := min(now.Unix()+c.TTL, d.ExpiresAt, a.NotAfter.Unix())
	if expires < now.Unix()+300 || now.Before(a.NotBefore) {
		return nil, Counter{}, ErrPolicy
	}
	next := prior
	next.Sequence++
	next.IssuedAt = now.Unix()
	payload, _ := json.Marshal(map[string]any{"v": 1, "type": "bootstrap", "kid": a.KeyID, "alg": "Ed25519", "epoch": a.Epoch, "seq": next.Sequence,
		"issued_at": now.Unix(), "expires_at": expires, "scope": envelope.Scope{}, "data": c.Manifest})
	signature := ed25519.Sign(key, envelope.PAE("application/vnd.netode.bootstrap.v1+json", payload))
	bootstrap, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.netode.bootstrap.v1+json", "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": a.KeyID, "sig": base64.StdEncoding.EncodeToString(signature)}}})
	o, err := envelope.Verify(bootstrap, a, envelope.Scope{}, now)
	if err != nil {
		return nil, Counter{}, ErrPolicy
	}
	if _, err = fetch.DecodeManifest(o); err != nil {
		return nil, Counter{}, ErrPolicy
	}
	raw, _ := json.Marshal(cache.MetadataBundle{V: 1, Roots: c.Roots, Delegation: c.Delegation, Bootstrap: bootstrap, RoutingPreset: c.RoutingPreset})
	if _, err = cache.DecodeMetadata(raw); err != nil {
		return nil, Counter{}, ErrPolicy
	}
	if len(c.RoutingPreset) != 0 && validateClientUpdate(c.Root, nil, raw, now) != nil {
		return nil, Counter{}, ErrPolicy
	}
	return raw, next, nil
}

func Check(c Config, key ed25519.PrivateKey, counter Counter, raw []byte, now time.Time) error {
	_, a, err := authority(c, key, now)
	if err != nil {
		return err
	}
	b, err := cache.DecodeMetadata(raw)
	if err != nil {
		return err
	}
	if counter.V != 1 || counter.KeyID != a.KeyID || counter.Epoch != a.Epoch || counter.PublicKey != base64.RawURLEncoding.EncodeToString(a.PublicKey) || counter.Sequence > a.MaxSequence {
		return ErrPolicy
	}
	o, err := envelope.Verify(b.Bootstrap, a, envelope.Scope{}, now)
	if err != nil || o.Checkpoint().Sequence > counter.Sequence || counter.IssuedAt > now.Unix() {
		return ErrPolicy
	}
	m, err := fetch.DecodeManifest(o)
	if err != nil {
		return ErrPolicy
	}
	wanted, _ := json.Marshal(c.Manifest)
	actual, _ := json.Marshal(m)
	if string(wanted) != string(actual) || !sameJSON(c.Delegation, b.Delegation) {
		return ErrPolicy
	}
	wantedRoots, _ := json.Marshal(c.Roots)
	actualRoots, _ := json.Marshal(b.Roots)
	if !sameJSON(wantedRoots, actualRoots) {
		return ErrPolicy
	}
	if len(c.RoutingPreset) != 0 || len(b.RoutingPreset) != 0 {
		if !sameJSON(c.RoutingPreset, b.RoutingPreset) || validateClientUpdate(c.Root, nil, raw, now) != nil {
			return ErrPolicy
		}
	}
	return nil
}

// GuardPresetUpdate preserves the preset generation known to existing clients.
func GuardPresetUpdate(root trust.Root, previous, next []byte, now time.Time) error {
	b, err := cache.DecodeMetadata(previous)
	if err != nil {
		return ErrPolicy
	}
	if len(b.RoutingPreset) == 0 {
		return nil
	}
	candidate, err := cache.DecodeMetadata(next)
	if err != nil || len(candidate.RoutingPreset) == 0 {
		return ErrPolicy
	}
	state, err := cache.SeedMetadata(previous, root, cache.Sample{Wall: now.Unix(), Elapsed: 1, Boot: 1})
	if err != nil {
		return ErrPolicy
	}
	return validateClientUpdate(root, state, next, now)
}

func validateClientUpdate(root trust.Root, state []byte, bundle json.RawMessage, now time.Time) error {
	request, err := json.Marshal(map[string]any{"v": 2, "id": "publisher", "op": "install_metadata",
		"params": map[string]any{"bundle": bundle}})
	if err != nil {
		return ErrPolicy
	}
	if _, err = cache.Apply(state, request, root, envelope.Scope{}, cache.Sample{Wall: now.Unix(), Elapsed: 1, Boot: 1}); err != nil {
		return ErrPolicy
	}
	return nil
}

// GuardCounter only refuses publication. The existing public artifact is an
// additional conservative floor, NOT an authority accepted by this function.
// It detects a stale restored private counter when the newer publication survives.
func GuardCounter(counter Counter, raw []byte) error {
	b, err := cache.DecodeMetadata(raw)
	if err != nil {
		return ErrPolicy
	}
	var wire struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(b.Bootstrap, &wire) != nil {
		return ErrPolicy
	}
	payload, err := envelope.DecodeBase64(wire.Payload)
	if err != nil {
		return ErrPolicy
	}
	var hint struct {
		KeyID    string `json:"kid"`
		Epoch    uint64 `json:"epoch"`
		Sequence uint64 `json:"seq"`
		IssuedAt int64  `json:"issued_at"`
	}
	if json.Unmarshal(payload, &hint) != nil || hint.KeyID != counter.KeyID || hint.Epoch != counter.Epoch || hint.Sequence == 0 || hint.Sequence > counter.Sequence || hint.IssuedAt <= 0 || hint.IssuedAt > counter.IssuedAt {
		return ErrPolicy
	}
	return nil
}

func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	l, _ := json.Marshal(x)
	r, _ := json.Marshal(y)
	return string(l) == string(r)
}
func Fingerprint(raw []byte) string { hash := sha256.Sum256(raw); return hex.EncodeToString(hash[:]) }
