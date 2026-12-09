// lab-fixture writes private laboratory vectors; it never connects to a node.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
	"os"
	"regexp"
	"strings"
	"time"
)

func main() {
	rootOnly := flag.Bool("root", false, "print public debug root")
	profilePath := flag.String("profile", "", "private lab endpoint file")
	out := flag.String("output", "", "private output file")
	sequence := flag.Uint64("sequence", 10, "laboratory profile sequence")
	version := flag.Uint64("trust-version", 1, "laboratory delegation version")
	apiPolicy := flag.String("api-policy", "", "public lab API policy file")
	stagingPublic := flag.String("staging-public", "", "public staging signer descriptor, DEBUG roots only")
	backendPublic := flag.String("backend-public", "", "public backend profile-policy.json, DEBUG roots only")
	previousBackendPublic := flag.String("previous-backend-public", "", "retain previous backend authority during an explicit DEBUG transition")
	revokeBackendKID := flag.String("revoke-backend-kid", "", "revoke a retired backend profile signer after installing its replacement")
	bootstrapSeq := flag.Uint64("bootstrap-sequence", 10, "laboratory bootstrap sequence")
	bootstrapPublic := flag.String("bootstrap-public", "", "public online metadata bootstrap role, DEBUG roots only")
	flag.Parse()
	if *rootOnly {
		raw, _ := json.Marshal(labfixture.Root())
		os.Stdout.Write(raw)
		return
	}
	if *out == "" {
		panic("output path required")
	}
	if *sequence < 2 || *sequence > 1000 || *version < 1 {
		panic("invalid fixture version")
	}
	p := labfixture.Endpoint()
	if *profilePath != "" {
		raw, e := os.ReadFile(*profilePath)
		if e != nil {
			panic("profile read failed")
		}
		if _, e = profile.ComposeLab(raw); e != nil {
			panic("profile invalid")
		}
		if json.Unmarshal(raw, &p) != nil {
			panic("profile decode failed")
		}
	}
	now := time.Now().UTC()
	extras := []trust.Role{}
	if *bootstrapPublic != "" {
		raw, e := os.ReadFile(*bootstrapPublic)
		var role trust.Role
		if e != nil || len(raw) > 8192 || envelope.DecodeStrict(raw, &role) != nil || role.Kind != envelope.Bootstrap ||
			!regexp.MustCompile(`^metadata-bootstrap-v[1-9][0-9]{0,8}$`).MatchString(role.KeyID) || role.Epoch < 2 || role.Epoch > envelope.MaxSequence || role.MaxSequence != 1000000 ||
			role.NotBefore > now.Unix() || role.NotAfter <= now.Unix() || *apiPolicy == "" {
			panic("bootstrap public policy invalid")
		}
		role.NotBefore = max(role.NotBefore, now.Unix()-60)
		extras = append(extras, role)
	}
	if *stagingPublic != "" {
		if *apiPolicy == "" {
			panic("staging requires root-authorized API policy")
		}
		raw, e := os.ReadFile(*stagingPublic)
		if e != nil || len(raw) > 8192 {
			panic("staging public descriptor unavailable")
		}
		var values map[string]json.RawMessage
		if envelope.DecodeStrict(raw, &values) != nil {
			panic("staging public descriptor invalid")
		}
		var public, kid string
		var epoch, maxSeq uint64
		if json.Unmarshal(values["profile_public_key"], &public) != nil || json.Unmarshal(values["profile_kid"], &kid) != nil || json.Unmarshal(values["profile_epoch"], &epoch) != nil || json.Unmarshal(values["profile_max_sequence"], &maxSeq) != nil {
			panic("staging signer invalid")
		}
		key, e := base64.RawURLEncoding.Strict().DecodeString(public)
		if e != nil || len(key) != 32 || kid != "staging-profile" || epoch != 1 || maxSeq != 1000000 {
			panic("staging signer invalid")
		}
		extras = append(extras, trust.Role{KeyID: kid, Kind: "profile", Epoch: epoch, MaxSequence: maxSeq, PublicKey: public, NotBefore: now.Unix() - 60, NotAfter: now.Unix() + 7*86400})
	}
	backendKID := regexp.MustCompile(`^mobile-profile-v[1-9][0-9]{0,8}$`)
	if *previousBackendPublic != "" && *backendPublic == "" {
		panic("replacement backend policy required")
	}
	for _, backendPath := range []string{*previousBackendPublic, *backendPublic} {
		if backendPath == "" {
			continue
		}
		if *apiPolicy == "" {
			panic("backend requires root-authorized API policy")
		}
		raw, e := os.ReadFile(backendPath)
		var policy struct {
			KID       string `json:"kid"`
			Epoch     uint64 `json:"epoch"`
			MaxSeq    uint64 `json:"max_seq"`
			NotBefore int64  `json:"not_before"`
			NotAfter  int64  `json:"not_after"`
			Public    string `json:"public_key"`
		}
		if e != nil || len(raw) > 8192 || envelope.DecodeStrict(raw, &policy) != nil || envelope.ExactMembers(raw, "kid", "epoch", "max_seq", "not_before", "not_after", "public_key") != nil {
			panic("backend public policy invalid")
		}
		key, e := base64.RawURLEncoding.Strict().DecodeString(policy.Public)
		if e != nil || len(key) != 32 || !backendKID.MatchString(policy.KID) || policy.Epoch < 1 || policy.Epoch > envelope.MaxSequence || policy.MaxSeq != 1000000 || policy.NotBefore < 0 || policy.NotBefore > now.Unix() || policy.NotAfter <= now.Unix() || policy.NotAfter > now.Unix()+89*86400 {
			panic("backend signer authority invalid")
		}
		extras = append(extras, trust.Role{KeyID: policy.KID, Kind: "profile", Epoch: policy.Epoch, MaxSequence: policy.MaxSeq, PublicKey: policy.Public, NotBefore: max(policy.NotBefore, now.Unix()-60), NotAfter: policy.NotAfter})
	}
	bundle := labfixture.Bundle(now, p)
	request := func(id, op string, raw []byte) json.RawMessage {
		return labfixture.Request(id, op, map[string]any{"envelope": json.RawMessage(raw)})
	}
	fixtures := map[string]any{"trust": request("trust-test", "install_trust", labfixture.Delegation(now, *version, []string{})), "profile": request("profile-test", "install_profile", labfixture.Profile(now, *sequence, bundle, labfixture.Scope())), "older": request("rollback-test", "install_profile", labfixture.Profile(now, *sequence-1, bundle, labfixture.Scope()))}
	if *apiPolicy != "" {
		raw, err := os.ReadFile(*apiPolicy)
		if err != nil {
			panic("API policy read failed")
		}
		var m fetch.Manifest
		if envelope.DecodeStrict(raw, &m) != nil {
			panic("API policy invalid")
		}
		if *backendPublic != "" && fetch.ValidateMobileRealm("production", "password_login", m.Edges) != nil {
			panic("backend API realm policy invalid")
		}
		encoded := labfixture.Bootstrap(now, *bootstrapSeq, m)
		a := envelope.Authority{KeyID: "lab-bootstrap", Kind: envelope.Bootstrap, Epoch: 1, MaxSequence: 1000, PublicKey: labfixture.Key(55).Public().(ed25519.PublicKey), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(89 * 24 * time.Hour)}
		o, err := envelope.Verify(encoded, a, envelope.Scope{}, now)
		if err != nil {
			panic("API manifest invalid")
		}
		if _, err = fetch.DecodeManifest(o); err != nil {
			panic("API manifest policy invalid")
		}
		digest, err := fetch.IdentityDigest(m)
		if err != nil {
			panic("API identity policy invalid")
		}
		revoked := []string{}
		if *revokeBackendKID != "" {
			for _, kid := range strings.Split(*revokeBackendKID, ",") {
				if !backendKID.MatchString(kid) {
					panic("invalid retired backend key")
				}
				revoked = append(revoked, kid)
			}
		}
		delegation := labfixture.DelegationWithAPIAndRoles(now, *version, revoked, digest, extras)
		if _, _, err := trust.Verify(delegation, labfixture.Root(), now); err != nil {
			panic("generated authority invalid")
		}
		fixtures["trust"] = request("trust-test", "install_trust", delegation)
		fixtures["bootstrap"] = request("bootstrap-test", "install_bootstrap", encoded)
	}
	alternate := bundle
	alternate.OfflineUntil--
	fixtures["conflict"] = request("conflict-test", "install_profile", labfixture.Profile(now, *sequence, alternate, labfixture.Scope()))
	raw, e := json.Marshal(fixtures)
	if e != nil {
		panic("fixture encode failed")
	}
	if os.WriteFile(*out, raw, 0600) != nil {
		panic("fixture write failed")
	}
}
