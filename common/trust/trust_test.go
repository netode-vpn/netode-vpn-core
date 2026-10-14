package trust_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
	"testing"
	"time"
)

func TestDelegationThresholdAndOnlineCannotAuthorize(t *testing.T) {
	now := time.Unix(1800000000, 0)
	raw := labfixture.Delegation(now, 1, []string{})
	d, _, e := trust.Verify(raw, labfixture.Root(), now)
	if e != nil {
		t.Fatal(e)
	}
	weak := labfixture.Sign(trust.DelegationType, d, []string{"lab-root-a"}, []ed25519.PrivateKey{labfixture.Key(50)})
	if _, _, e = trust.Verify(weak, labfixture.Root(), now); e == nil {
		t.Fatal("threshold bypass")
	}
	forged := labfixture.Sign(trust.DelegationType, d, []string{"lab-profile"}, []ed25519.PrivateKey{labfixture.Key(53)})
	if _, _, e = trust.Verify(forged, labfixture.Root(), now); e == nil {
		t.Fatal("online key authorized itself")
	}
	var w map[string]json.RawMessage
	_ = json.Unmarshal(raw, &w)
	var sigs []json.RawMessage
	_ = json.Unmarshal(w["signatures"], &sigs)
	w["signatures"], _ = json.Marshal([]json.RawMessage{sigs[0], sigs[0]})
	dup, _ := json.Marshal(w)
	if _, _, e = trust.Verify(dup, labfixture.Root(), now); e == nil {
		t.Fatal("duplicate threshold counted")
	}
}
func TestRootRotationBothThresholdsAndSequence(t *testing.T) {
	now := time.Unix(1800000000, 0)
	old := labfixture.Root()
	next := old
	next.Version = 2
	next.Keys = []trust.Key{{"new-a", base64.RawURLEncoding.EncodeToString(labfixture.Key(60).Public().(ed25519.PublicKey))}, {"new-b", base64.RawURLEncoding.EncodeToString(labfixture.Key(61).Public().(ed25519.PublicKey))}}
	weak := labfixture.Sign(trust.RootType, next, []string{"lab-root-a", "lab-root-b"}, []ed25519.PrivateKey{labfixture.Key(50), labfixture.Key(51)})
	if _, e := trust.Rotate(weak, old, now); e == nil {
		t.Fatal("new threshold absent")
	}
	valid := func() []byte {
		return labfixture.Sign(trust.RootType, next, []string{"lab-root-a", "lab-root-b", "new-a", "new-b"}, []ed25519.PrivateKey{labfixture.Key(50), labfixture.Key(51), labfixture.Key(60), labfixture.Key(61)})
	}
	if _, e := trust.Rotate(valid(), old, now); e != nil {
		t.Fatal(e)
	}
	next.Version = 3
	if _, e := trust.Rotate(valid(), old, now); e == nil {
		t.Fatal("root version skipped")
	}
}
