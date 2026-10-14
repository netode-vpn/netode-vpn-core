// Package labfixture provides PUBLIC, deterministic test keys. Never authorize
// these keys in production. Android accepts them only in a DEBUG build.
package labfixture

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
	"time"
)

func Key(seed byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)) }
func Root() trust.Root {
	keys := []trust.Key{}
	for i, seed := range []byte{50, 51, 52} {
		keys = append(keys, trust.Key{ID: []string{"lab-root-a", "lab-root-b", "lab-root-c"}[i], PublicKey: base64.RawURLEncoding.EncodeToString(Key(seed).Public().(ed25519.PublicKey))})
	}
	return trust.Root{V: 1, Type: "root", Version: 1, ExpiresAt: 2051222400, Threshold: 2, Keys: keys}
}
func Scope() envelope.Scope {
	return envelope.Scope{AccountScope: "lab-account", DeviceKeyThumbprint: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), ProfileVariant: "singbox-v1"}
}
func Sign(kind string, payload any, ids []string, keys []ed25519.PrivateKey) []byte {
	p, _ := json.Marshal(payload)
	signatures := []map[string]string{}
	for i, key := range keys {
		signatures = append(signatures, map[string]string{"keyid": ids[i], "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(key, envelope.PAE(kind, p)))})
	}
	raw, _ := json.Marshal(map[string]any{"payloadType": kind, "payload": base64.StdEncoding.EncodeToString(p), "signatures": signatures})
	return raw
}
func Delegation(now time.Time, version uint64, revoked []string) []byte {
	return DelegationWithAPI(now, version, revoked, "")
}
func DelegationWithAPI(now time.Time, version uint64, revoked []string, digest string) []byte {
	return DelegationWithAPIAndRole(now, version, revoked, digest, nil)
}
func DelegationWithAPIAndRole(now time.Time, version uint64, revoked []string, digest string, extra *trust.Role) []byte {
	extras := []trust.Role{}
	if extra != nil {
		extras = append(extras, *extra)
	}
	return DelegationWithAPIAndRoles(now, version, revoked, digest, extras)
}
func DelegationWithAPIAndRoles(now time.Time, version uint64, revoked []string, digest string, extras []trust.Role) []byte {
	if revoked == nil {
		revoked = []string{}
	}
	roles := []trust.Role{{KeyID: "lab-profile", Kind: "profile", Epoch: 1, MaxSequence: 1000, PublicKey: base64.RawURLEncoding.EncodeToString(Key(53).Public().(ed25519.PublicKey)), NotBefore: now.Unix() - 60, NotAfter: now.Unix() + 89*86400}}
	profileRevoked := false
	for _, id := range revoked {
		if id == "lab-profile" {
			profileRevoked = true
		}
	}
	if profileRevoked {
		roles = []trust.Role{{KeyID: "lab-next", Kind: "profile", Epoch: 2, MaxSequence: 1000, PublicKey: base64.RawURLEncoding.EncodeToString(Key(54).Public().(ed25519.PublicKey)), NotBefore: now.Unix() - 60, NotAfter: now.Unix() + 89*86400}}
	}
	roles = append(roles, trust.Role{KeyID: "lab-bootstrap", Kind: "bootstrap", Epoch: 1, MaxSequence: 1000, PublicKey: base64.RawURLEncoding.EncodeToString(Key(55).Public().(ed25519.PublicKey)), NotBefore: now.Unix() - 60, NotAfter: now.Unix() + 89*86400})
	for _, id := range revoked {
		if id == "lab-bootstrap" {
			roles[len(roles)-1].KeyID = "lab-bootstrap-next"
			roles[len(roles)-1].Epoch = 2
			roles[len(roles)-1].PublicKey = base64.RawURLEncoding.EncodeToString(Key(56).Public().(ed25519.PublicKey))
		}
	}
	roles = append(roles, extras...)
	d := trust.Delegation{V: 1, Type: "delegation", Version: version, RootVersion: 1, IssuedAt: now.Unix() - 60, ExpiresAt: now.Unix() + 89*86400, Roles: roles, Revoked: revoked, APIIdentityDigest: digest}
	return Sign(trust.DelegationType, d, []string{"lab-root-a", "lab-root-b"}, []ed25519.PrivateKey{Key(50), Key(51)})
}
func Bundle(now time.Time, p profile.LabProfile) profile.Bundle {
	flow := ""
	if p.Flow != nil {
		flow = *p.Flow
	}
	return profile.Bundle{V: 1, RefreshAfter: now.Unix() + 600, OfflineUntil: now.Unix() + 86400, EntitlementUntil: now.Unix() + 86400, Endpoints: []profile.Endpoint{{ID: "lab-node", Protocol: "vless", Server: p.Server, Port: p.Port, VLESS: profile.VLESS{UUID: p.UUID, Flow: flow}, TLS: profile.Reality{Mode: "reality", ServerName: p.ServerName, PublicKey: p.PublicKey, ShortID: p.ShortID}}}}
}
func Profile(now time.Time, seq uint64, b profile.Bundle, scope envelope.Scope) []byte {
	meta := map[string]any{"v": 1, "type": "profile", "kid": "lab-profile", "alg": "Ed25519", "epoch": 1, "seq": seq, "issued_at": now.Unix() - 30, "expires_at": now.Unix() + 1200, "scope": scope, "data": b}
	return Sign("application/vnd.netode.profile.v1+json", meta, []string{"lab-profile"}, []ed25519.PrivateKey{Key(53)})
}
func Bootstrap(now time.Time, seq uint64, m fetch.Manifest) []byte {
	meta := map[string]any{"v": 1, "type": "bootstrap", "kid": "lab-bootstrap", "alg": "Ed25519", "epoch": 1, "seq": seq, "issued_at": now.Unix() - 30, "expires_at": now.Unix() + 86400, "scope": envelope.Scope{}, "data": m}
	return Sign("application/vnd.netode.bootstrap.v1+json", meta, []string{"lab-bootstrap"}, []ed25519.PrivateKey{Key(55)})
}
func Request(id, op string, params any) []byte {
	raw, _ := json.Marshal(map[string]any{"v": 2, "id": id, "op": op, "params": params})
	return raw
}
func Endpoint() profile.LabProfile {
	flow := ""
	return profile.LabProfile{Server: "192.0.2.1", Port: 443, UUID: "00112233-4455-6677-8899-aabbccddeeff", ServerName: "example.com", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "abcd", Flow: &flow}
}
