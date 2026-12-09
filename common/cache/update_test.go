package cache

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/common/update"
	"netode.local/netcore/internal/labfixture"
)

func TestSignedUpdateRoleRollbackAndRevocation(t *testing.T) {
	state, sample, _ := metadataFixture(t)
	key := labfixture.Key(61)
	role := trust.Role{KeyID: "lab-update", Kind: envelope.Update, Epoch: 1, MaxSequence: 1000,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		NotBefore: testTime.Unix() - 60, NotAfter: testTime.Unix() + 10_000}
	apply := func(state []byte, op string, params any) (Result, error) {
		return Apply(state, labfixture.Request("update-test", op, params), labfixture.Root(), labfixture.Scope(), sample)
	}
	artifact := update.Artifact{PackageID: "xyz.netode.app", Channel: "direct", Platform: "android", ABI: "arm64-v8a",
		Version: "1.1", VersionCode: 2, MinSDK: 26, Size: 128, SHA256: strings.Repeat("a", 64),
		SigningLineage: []string{strings.Repeat("b", 64)}}
	target := update.Target{PackageID: artifact.PackageID, Channel: artifact.Channel, ABI: artifact.ABI, SDK: 29,
		VersionCode: 1, SignerSHA256: artifact.SigningLineage[0]}
	signed := func(id string, signingKey ed25519.PrivateKey, seq int, entries []update.Artifact) json.RawMessage {
		return labfixture.Sign("application/vnd.netode.update.v1+json", map[string]any{"v": 1, "type": envelope.Update,
			"kid": id, "alg": "Ed25519", "epoch": 1, "seq": seq, "issued_at": testTime.Unix() - 30,
			"expires_at": testTime.Unix() + 1200, "scope": envelope.Scope{}, "data": map[string]any{"updates": entries}},
			[]string{id}, []ed25519.PrivateKey{signingKey})
	}
	manifest := signed(role.KeyID, key, 10, []update.Artifact{artifact})
	install := func(state []byte, manifest json.RawMessage) (Result, error) {
		return apply(state, "install_update_manifest", map[string]any{"envelope": manifest})
	}
	if _, err := install(state, manifest); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("manifest accepted before update role was delegated", err)
	}
	delegate := func(state []byte, role *trust.Role, version uint64, revoked []string) (Result, error) {
		raw := labfixture.DelegationWithAPIAndRole(testTime, version, revoked, "", role)
		return apply(state, "install_trust", map[string]any{"envelope": json.RawMessage(raw)})
	}
	sharedKey := role
	sharedKey.PublicKey = base64.RawURLEncoding.EncodeToString(labfixture.Key(55).Public().(ed25519.PublicKey))
	if _, err := delegate(state, &sharedKey, 3, nil); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("bootstrap signer was reused as update signer", err)
	}
	delegated, err := delegate(state, &role, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := install(delegated.State, signed("lab-bootstrap", labfixture.Key(55), 10, []update.Artifact{artifact})); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("bootstrap could sign updates", err)
	}
	if _, err := install(delegated.State, signed(role.KeyID, labfixture.Key(62), 10, []update.Artifact{artifact})); !errors.Is(err, envelope.ErrSignature) {
		t.Fatal("forged signature accepted", err)
	}
	accepted, err := install(delegated.State, manifest)
	if err != nil || accepted.Response.Code != "OK" {
		t.Fatal("signed update rejected", err)
	}
	if shown, err := apply(accepted.State, "app_update_status", target); err != nil || shown.Response.Data.(map[string]any)["available"] != true {
		t.Fatal("compatible update not shown", err)
	}
	if duplicate, err := install(accepted.State, manifest); err != nil || duplicate.Response.Code != "UNCHANGED" {
		t.Fatal("manifest replay was not idempotent", err)
	}
	for _, seq := range []int{9, 10} {
		if _, err := install(accepted.State, signed(role.KeyID, key, seq, []update.Artifact{})); !errors.Is(err, envelope.ErrRollback) {
			t.Fatal("rollback or equivocation accepted", err)
		}
	}
	revoked, err := delegate(accepted.State, nil, 4, []string{role.KeyID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := apply(revoked.State, "app_update_status", target); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("revoked signer was still offered", err)
	}
	if _, err := apply(revoked.State, "start", map[string]any{"endpoint_id": "lab-node"}); err != nil {
		t.Fatal("revoking the update key blocked the existing VPN profile", err)
	}
	later := sample
	later.Elapsed += 1_201_000
	status := labfixture.Request("expired-update", "app_update_status", target)
	if _, err := Apply(accepted.State, status, labfixture.Root(), labfixture.Scope(), later); !errors.Is(err, envelope.ErrTime) {
		t.Fatal("expired update was still offered", err)
	}
}
