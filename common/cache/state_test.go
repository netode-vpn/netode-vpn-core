package cache

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
	"testing"
	"time"
)

var testTime = time.Unix(1800000000, 0)

func install(t *testing.T) ([]byte, []byte, Sample) {
	t.Helper()
	sample := Sample{testTime.Unix(), 1000, 3}
	req := labfixture.Request("trust", "install_trust", map[string]any{"envelope": json.RawMessage(labfixture.Delegation(testTime, 1, []string{}))})
	r, e := Apply(nil, req, labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	p := labfixture.Profile(testTime, 10, labfixture.Bundle(testTime, labfixture.Endpoint()), labfixture.Scope())
	req = labfixture.Request("profile", "install_profile", map[string]any{"envelope": json.RawMessage(p)})
	r, e = Apply(r.State, req, labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	return r.State, req, sample
}
func TestCacheRestoreExpiryRollbackAndRepeat(t *testing.T) {
	state, repeat, sample := install(t)
	r, e := Apply(state, repeat, labfixture.Root(), labfixture.Scope(), sample)
	if e != nil || r.Response.Code != "UNCHANGED" || string(r.State) != string(state) {
		t.Fatalf("repeat changed freshness: %v", e)
	}
	for _, seq := range []uint64{9, 10} {
		b := labfixture.Bundle(testTime, labfixture.Endpoint())
		b.OfflineUntil--
		req := labfixture.Request("bad", "install_profile", map[string]any{"envelope": json.RawMessage(labfixture.Profile(testTime, seq, b, labfixture.Scope()))})
		if _, e = Apply(state, req, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(e, envelope.ErrRollback) {
			t.Fatalf("rollback/equivocation accepted: %v", e)
		}
	}
	start := labfixture.Request("start", "start", map[string]any{"endpoint_id": "lab-node"})
	sample.Elapsed += 3600 * 1000
	sample.Wall = 1
	r, e = Apply(state, start, labfixture.Root(), labfixture.Scope(), sample)
	if e != nil || r.Config == "" || r.Node != "192.0.2.1" {
		t.Fatalf("cache after fresh expiry failed: %v", e)
	}
	sample.Elapsed += 86400 * 1000
	if _, e = Apply(state, start, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(e, envelope.ErrTime) {
		t.Fatalf("offline expiry accepted: %v", e)
	}
	sample = Sample{testTime.Unix() - 1, 5, 4}
	if _, e = Apply(state, start, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(e, ErrClock) {
		t.Fatalf("reboot rollback accepted: %v", e)
	}
}
func TestCacheScopeRevocationAndClear(t *testing.T) {
	state, _, sample := install(t)
	start := labfixture.Request("start", "start", map[string]any{"endpoint_id": "lab-node"})
	scope := labfixture.Scope()
	scope.AccountScope = "other"
	if _, e := Apply(state, start, labfixture.Root(), scope, sample); !errors.Is(e, envelope.ErrScope) {
		t.Fatal(e)
	}
	revoke := labfixture.Request("revoke", "install_trust", map[string]any{"envelope": json.RawMessage(labfixture.Delegation(testTime, 2, []string{"lab-profile"}))})
	r, e := Apply(state, revoke, labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Apply(r.State, start, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(e, trust.ErrTrust) {
		t.Fatalf("revoked signer cached: %v", e)
	}
	clear := labfixture.Request("clear", "clear_profile", map[string]any{})
	r, e = Apply(state, clear, labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	var saved State
	_ = json.Unmarshal(r.State, &saved)
	if len(saved.Checkpoints) != 1 || saved.Profile != nil {
		t.Fatal("clear dropped high-water mark")
	}
	if _, e = Apply(r.State, start, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(e, ErrMissing) {
		t.Fatal(e)
	}
}
func TestAmbiguousRequestAndInvalidProfileDoNotApply(t *testing.T) {
	for _, raw := range []string{`{"v":2,"id":"x","op":"start","params":{"endpoint_id":"a","endpoint_id":"b"}}`, `{"v":2,"id":"x","op":"status","params":{"extra":1}}`, `{"V":2,"id":"x","op":"status","params":{}}`} {
		if _, e := ParseRequest([]byte(raw)); e == nil {
			t.Fatal("ambiguous request accepted")
		}
	}
	state, _, sample := install(t)
	b := labfixture.Bundle(testTime, labfixture.Endpoint())
	b.Endpoints[0].Protocol = "arbitrary"
	req := labfixture.Request("bad", "install_profile", map[string]any{"envelope": json.RawMessage(labfixture.Profile(testTime, 11, b, labfixture.Scope()))})
	if _, e := Apply(state, req, labfixture.Root(), labfixture.Scope(), sample); e == nil {
		t.Fatal("unknown protocol accepted")
	}
}

func TestPaidCacheOutlivesDelegationAndRootRotation(t *testing.T) {
	state, _, sample := install(t)
	b := labfixture.Bundle(testTime, labfixture.Endpoint())
	b.OfflineUntil = testTime.Unix() + 800*86400
	b.EntitlementUntil = b.OfflineUntil
	newer := labfixture.Request("long", "install_profile", map[string]any{"envelope": json.RawMessage(labfixture.Profile(testTime, 11, b, labfixture.Scope()))})
	r, e := Apply(state, newer, labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	state = r.State
	sample.Elapsed += 90 * 86400 * 1000
	start := labfixture.Request("start", "start", map[string]any{"endpoint_id": "lab-node"})
	if _, e = Apply(state, start, labfixture.Root(), labfixture.Scope(), sample); e != nil {
		t.Fatalf("paid cache lost with expired delegation: %v", e)
	}
	if _, e = Apply(state, newer, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(e, trust.ErrTrust) {
		t.Fatalf("new object accepted through expired delegation: %v", e)
	}
	sample.Elapsed = 1000 + 799*86400*1000
	if _, e = Apply(state, start, labfixture.Root(), labfixture.Scope(), sample); e != nil {
		t.Fatalf("paid duration was arbitrarily truncated: %v", e)
	}
	sample = Sample{testTime.Unix(), 1000, 3}
	next := labfixture.Root()
	next.Version++
	rotation := labfixture.Sign(trust.RootType, next, []string{"lab-root-a", "lab-root-b"}, []ed25519.PrivateKey{labfixture.Key(50), labfixture.Key(51)})
	req := labfixture.Request("rotate", "rotate_root", map[string]any{"envelope": json.RawMessage(rotation)})
	r, e = Apply(state, req, labfixture.Root(), labfixture.Scope(), sample)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Apply(r.State, start, labfixture.Root(), labfixture.Scope(), sample); e != nil {
		t.Fatalf("cached root history lost: %v", e)
	}
	if _, e = Apply(r.State, newer, labfixture.Root(), labfixture.Scope(), sample); !errors.Is(e, trust.ErrTrust) {
		t.Fatalf("old root delegation accepted a fresh object: %v", e)
	}
}

func FuzzParseRequestNeverPanics(f *testing.F) {
	f.Add([]byte(`{"v":2,"id":"x","op":"status","params":{}}`))
	f.Add([]byte(`{"v":2,"id":"x","op":"start","params":{"endpoint_id":"lab-node"}}`))
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = ParseRequest(raw) })
}

func TestSignedEndpointCannotTargetLocalServices(t *testing.T) {
	state, _, sample := install(t)
	for _, server := range []string{"127.0.0.1", "192.168.1.1", "10.0.0.1", "169.254.1.1", "100.96.0.1", "198.18.0.1", "224.0.0.1", "::ffff:2.27.105.63"} {
		b := labfixture.Bundle(testTime, labfixture.Endpoint())
		b.Endpoints[0].Server = server
		req := labfixture.Request("local", "install_profile", map[string]any{"envelope": json.RawMessage(labfixture.Profile(testTime, 11, b, labfixture.Scope()))})
		if _, e := Apply(state, req, labfixture.Root(), labfixture.Scope(), sample); e == nil {
			t.Fatalf("local service address accepted: %s", server)
		}
	}
}
