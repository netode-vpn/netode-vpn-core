package cache

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/common/update"
	"netode.local/netcore/internal/labfixture"
)

func TestCriticalUpdatePolicyScopeAndRecovery(t *testing.T) {
	state, sample, _ := metadataFixture(t)
	key := labfixture.Key(62)
	role := trust.Role{KeyID: "lab-update-policy", Kind: envelope.UpdatePolicy, Epoch: 1, MaxSequence: 100,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		NotBefore: testTime.Unix() - 60, NotAfter: testTime.Unix() + 8*86400}
	apply := func(state []byte, op string, params any, at Sample) (Result, error) {
		return Apply(state, labfixture.Request("policy-test", op, params), labfixture.Root(), labfixture.Scope(), at)
	}
	sign := func(kid string, signer ed25519.PrivateKey, seq int, expires int64, rules []update.Restriction) json.RawMessage {
		return labfixture.Sign("application/vnd.netode.update-policy.v1+json", map[string]any{
			"v": 1, "type": envelope.UpdatePolicy, "kid": kid, "alg": "Ed25519", "epoch": 1, "seq": seq,
			"issued_at": testTime.Unix() - 30, "expires_at": expires, "scope": envelope.Scope{},
			"data": map[string]any{"restrictions": rules},
		}, []string{kid}, []ed25519.PrivateKey{signer})
	}
	delegate := func(state []byte, role *trust.Role, version uint64, revoked []string) (Result, error) {
		got := labfixture.DelegationWithAPIAndRole(testTime, version, revoked, "", role)
		return apply(state, "install_trust", map[string]any{"envelope": json.RawMessage(got)}, sample)
	}
	install := func(state []byte, policy json.RawMessage) (Result, error) {
		return apply(state, "install_update_policy", map[string]any{"envelope": policy}, sample)
	}
	assertStatus := func(state []byte, at Sample, target update.PolicyTarget, configured, blocked bool) {
		t.Helper()
		got, err := apply(state, "app_update_policy_status", target, at)
		if err != nil {
			t.Fatal(err)
		}
		status := got.Response.Data.(updatePolicyStatus)
		if status.Configured != configured || (status.Restriction != nil) != blocked {
			t.Fatalf("unexpected policy status %+v for %+v", status, target)
		}
	}

	rule := update.Restriction{PackageID: "xyz.netode.app", Feature: update.CheckoutCreate,
		MinVersionCode: 2, Reason: "security_fix", Recovery: "update_app"}
	old := update.PolicyTarget{PackageID: rule.PackageID, VersionCode: 1}
	expires := testTime.Unix() + 120
	policy := sign(role.KeyID, key, 10, expires, []update.Restriction{rule})
	assertStatus(state, sample, old, false, false)
	if _, err := install(state, policy); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("unsigned delegation accepted", err)
	}
	delegated, err := delegate(state, &role, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(delegated.State, sample, old, true, false)
	if _, err := install(delegated.State, sign("lab-bootstrap", labfixture.Key(55), 10, expires, []update.Restriction{rule})); !errors.Is(err, trust.ErrTrust) {
		t.Fatal("bootstrap key authorized to sign policies", err)
	}
	badRule := rule
	badRule.Feature = "vpn_stop"
	if _, err := install(delegated.State, sign(role.KeyID, key, 10, expires, []update.Restriction{badRule})); !errors.Is(err, update.ErrManifest) {
		t.Fatal("unsupported feature accepted", err)
	}
	if _, err := install(delegated.State, sign(role.KeyID, key, 10, expires, []update.Restriction{rule, rule})); !errors.Is(err, update.ErrManifest) {
		t.Fatal("duplicate restriction accepted", err)
	}
	accepted, err := install(delegated.State, policy)
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(accepted.State, sample, old, true, true)
	assertStatus(accepted.State, sample, update.PolicyTarget{PackageID: rule.PackageID, VersionCode: 2}, true, false)
	assertStatus(accepted.State, sample, update.PolicyTarget{PackageID: "xyz.netode.app.qa", VersionCode: 1}, true, false)
	if _, err := apply(accepted.State, "start", map[string]any{"endpoint_id": "lab-node"}, sample); err != nil {
		t.Fatal("policy blocked VPN start", err)
	}
	if _, err := apply(accepted.State, "stop", map[string]any{}, sample); err != nil {
		t.Fatal("policy blocked VPN stop", err)
	}
	if got, err := install(accepted.State, policy); err != nil || got.Response.Code != "UNCHANGED" {
		t.Fatal("policy replay was not idempotent", err)
	}
	for _, seq := range []int{9, 10} {
		if _, err := install(accepted.State, sign(role.KeyID, key, seq, expires, []update.Restriction{})); !errors.Is(err, envelope.ErrRollback) {
			t.Fatal("rollback or equivocation accepted", err)
		}
	}
	withdrawn, err := install(accepted.State, sign(role.KeyID, key, 11, expires, []update.Restriction{}))
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(withdrawn.State, sample, old, true, false)
	later := sample
	later.Elapsed += 121_000
	assertStatus(accepted.State, later, old, true, false)
	revoked, err := delegate(accepted.State, nil, 4, []string{role.KeyID})
	if err != nil {
		t.Fatal(err)
	}
	assertStatus(revoked.State, sample, old, false, false)
}
