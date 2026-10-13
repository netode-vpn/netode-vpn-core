package envelope

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var testNow = time.Unix(1800000000, 0).UTC()

func testAuthority() (Authority, ed25519.PrivateKey, Scope) {
	// Public test material only; never use this deterministic key in a service.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	return Authority{
		KeyID: "test-profile-1", Kind: Profile, Epoch: 1, MaxSequence: 1000,
		PublicKey: key.Public().(ed25519.PublicKey),
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour),
	}, key, Scope{"account-1", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), "singbox"}
}

func testMetadata(scope Scope) metadata {
	return metadata{
		Version: 1, Kind: Profile, KeyID: "test-profile-1", Algorithm: "Ed25519", Epoch: 1, Sequence: 10,
		IssuedAt: testNow.Add(-time.Minute).Unix(), ExpiresAt: testNow.Add(time.Minute).Unix(),
		Scope: scope, Data: json.RawMessage(`{"label":"test profile"}`),
	}
}

func signedBytes(t *testing.T, payload []byte, kind, keyID string, key ed25519.PrivateKey) []byte {
	t.Helper()
	sig := ed25519.Sign(key, preAuthEncoding(kind, payload))
	raw, err := json.Marshal(signedEnvelope{kind, base64.StdEncoding.EncodeToString(payload), []wireSignature{{keyID, base64.StdEncoding.EncodeToString(sig)}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signedMeta(t *testing.T, meta metadata, key ed25519.PrivateKey) []byte {
	t.Helper()
	payload, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	return signedBytes(t, payload, payloadType(meta.Kind), meta.KeyID, key)
}

func TestVerifyValidAndImmutable(t *testing.T) {
	authority, key, scope := testAuthority()
	meta := testMetadata(scope)
	object, err := Verify(signedMeta(t, meta, key), authority, scope, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(object.Data(), meta.Data) || !object.ExpiresAt().Equal(time.Unix(meta.ExpiresAt, 0)) {
		t.Fatal("unexpected verified content")
	}
	data := object.Data()
	data[0] = '['
	if !bytes.Equal(object.Data(), meta.Data) {
		t.Fatal("caller mutated authenticated bytes")
	}
}

func TestRejectSignedMetadata(t *testing.T) {
	cases := []struct {
		name string
		edit func(*metadata)
		want error
	}{
		{"version", func(m *metadata) { m.Version = 2 }, ErrAuthority},
		{"algorithm", func(m *metadata) { m.Algorithm = "none" }, ErrAuthority},
		{"epoch", func(m *metadata) { m.Epoch++ }, ErrAuthority},
		{"zero-sequence", func(m *metadata) { m.Sequence = 0 }, ErrAuthority},
		{"poisoned-sequence", func(m *metadata) { m.Sequence = MaxSequence }, ErrAuthority},
		{"other-account", func(m *metadata) { m.Scope.AccountScope = "account-2" }, ErrScope},
		{"other-device", func(m *metadata) { m.Scope.DeviceKeyThumbprint = "other-device" }, ErrScope},
		{"other-variant", func(m *metadata) { m.Scope.ProfileVariant = "xray" }, ErrScope},
		{"expired", func(m *metadata) { m.ExpiresAt = testNow.Unix() }, ErrTime},
		{"future-issued", func(m *metadata) { m.IssuedAt = testNow.Add(time.Second).Unix() }, ErrTime},
		{"issued-before-delegation", func(m *metadata) { m.IssuedAt = testNow.Add(-2 * time.Hour).Unix() }, ErrTime},
		{"expiry-after-delegation", func(m *metadata) { m.ExpiresAt = testNow.Add(2 * time.Hour).Unix() }, ErrTime},
		{"inverted-time", func(m *metadata) { m.ExpiresAt = m.IssuedAt }, ErrTime},
		{"null-data", func(m *metadata) { m.Data = json.RawMessage(`null`) }, ErrFormat},
		{"array-data", func(m *metadata) { m.Data = json.RawMessage(`[]`) }, ErrFormat},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authority, key, scope := testAuthority()
			meta := testMetadata(scope)
			tc.edit(&meta)
			_, err := Verify(signedMeta(t, meta, key), authority, scope, testNow)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
		})
	}
}

func TestRejectTampering(t *testing.T) {
	authority, key, scope := testAuthority()
	raw := signedMeta(t, testMetadata(scope), key)
	var original signedEnvelope
	if err := json.Unmarshal(raw, &original); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		edit func(*signedEnvelope)
	}{
		{"payload", func(e *signedEnvelope) { e.Payload = base64.StdEncoding.EncodeToString([]byte(`{"tampered":true}`)) }},
		{"role", func(e *signedEnvelope) { e.PayloadType = payloadType(Bootstrap) }},
		{"key-hint", func(e *signedEnvelope) { e.Signatures[0].KeyID = "attacker" }},
		{"signature", func(e *signedEnvelope) { e.Signatures[0].Sig = base64.StdEncoding.EncodeToString(make([]byte, 64)) }},
		{"base64-whitespace", func(e *signedEnvelope) { e.Payload += "\n" }},
		{"multiple-signatures", func(e *signedEnvelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) }},
		{"no-signatures", func(e *signedEnvelope) { e.Signatures = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var copy signedEnvelope
			_ = json.Unmarshal(raw, &copy)
			tc.edit(&copy)
			changed, _ := json.Marshal(copy)
			if _, err := Verify(changed, authority, scope, testNow); err == nil {
				t.Fatal("tampered envelope accepted")
			}
		})
	}
	// A root key is not automatically a profile authority.
	badAuthority := authority
	badAuthority.Kind = "root"
	if _, err := Verify(raw, badAuthority, scope, testNow); !errors.Is(err, ErrAuthority) {
		t.Fatalf("root role accepted: %v", err)
	}
}

func TestRejectAmbiguousPayload(t *testing.T) {
	authority, key, scope := testAuthority()
	payload, _ := json.Marshal(testMetadata(scope))
	cases := map[string][]byte{
		"duplicate-top":     bytes.Replace(payload, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1),
		"escaped-duplicate": bytes.Replace(payload, []byte(`"v":1`), []byte(`"v":1,"\u0076":1`), 1),
		"wrong-case":        bytes.Replace(payload, []byte(`"v":1`), []byte(`"V":1`), 1),
		"unknown":           bytes.Replace(payload, []byte(`"v":1`), []byte(`"v":1,"extra":true`), 1),
		"duplicate-data":    bytes.Replace(payload, []byte(`{"label":"test profile"}`), []byte(`{"label":"one","label":"two"}`), 1),
		"scope-case":        bytes.Replace(payload, []byte(`"account_scope"`), []byte(`"ACCOUNT_SCOPE"`), 1),
		"trailing-json":     append(bytes.Clone(payload), []byte(` {}`)...),
		"null-version":      bytes.Replace(payload, []byte(`"v":1`), []byte(`"v":null`), 1),
		"null-scope-field":  bytes.Replace(payload, []byte(`"account_scope":"account-1"`), []byte(`"account_scope":null`), 1),
		"bad-unicode":       bytes.Replace(payload, []byte(`test profile`), []byte(`\ud800`), 1),
		"invalid-utf8":      bytes.Replace(payload, []byte(`test profile`), []byte{0xff}, 1),
		"oversized":         bytes.Repeat([]byte{' '}, MaxPayloadBytes+1),
		"deep-json":         bytes.Replace(payload, []byte(`{"label":"test profile"}`), []byte(`{"nested":`+strings.Repeat("[", 25)+`0`+strings.Repeat("]", 25)+`}`), 1),
	}
	for name, invalid := range cases {
		t.Run(name, func(t *testing.T) {
			raw := signedBytes(t, invalid, payloadType(Profile), authority.KeyID, key)
			if _, err := Verify(raw, authority, scope, testNow); !errors.Is(err, ErrFormat) {
				t.Fatalf("got %v; want invalid format", err)
			}
		})
	}
}

func TestBase64FormsAndDSSEVector(t *testing.T) {
	if got := string(preAuthEncoding("http://example.com/HelloWorld", []byte("hello world"))); got != "DSSEv1 29 http://example.com/HelloWorld 11 hello world" {
		t.Fatal("PAE does not match the DSSE reference vector:", got)
	}
	if got := string(preAuthEncoding("é", []byte("界"))); got != "DSSEv1 2 é 3 界" {
		t.Fatal("PAE lengths must count bytes")
	}
	authority, key, scope := testAuthority()
	raw := signedMeta(t, testMetadata(scope), key)
	var env signedEnvelope
	_ = json.Unmarshal(raw, &env)
	payload, _ := decodeBase64(env.Payload)
	sig, _ := decodeBase64(env.Signatures[0].Sig)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		env.Payload = enc.EncodeToString(payload)
		env.Signatures[0].Sig = enc.EncodeToString(sig)
		encoded, _ := json.Marshal(env)
		if _, err := Verify(encoded, authority, scope, testNow); err != nil {
			t.Fatal("DSSE base64 variant rejected:", err)
		}
	}
}

func TestBootstrapScopeAndAuthorityLimits(t *testing.T) {
	authority, key, _ := testAuthority()
	authority.Kind = Bootstrap
	meta := testMetadata(Scope{})
	meta.Kind = Bootstrap
	raw := signedMeta(t, meta, key)
	if _, err := Verify(raw, authority, Scope{}, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(raw, authority, Scope{AccountScope: "account-1"}, testNow); !errors.Is(err, ErrScope) {
		t.Fatal("public object used in an account scope:", err)
	}
	for _, now := range []time.Time{{}, authority.NotBefore.Add(-time.Second), authority.NotAfter} {
		if _, err := Verify(raw, authority, Scope{}, now); !errors.Is(err, ErrTime) {
			t.Fatal("invalid clock or expired delegation accepted:", err)
		}
	}
	wrongKey, _, _ := testAuthority()
	wrongKey.Kind = Bootstrap
	wrongKey.PublicKey = make([]byte, ed25519.PublicKeySize)
	if _, err := Verify(raw, wrongKey, Scope{}, testNow); !errors.Is(err, ErrSignature) {
		t.Fatal("untrusted key accepted:", err)
	}
	if _, err := Verify(bytes.Repeat([]byte{'x'}, MaxEnvelopeBytes+1), authority, Scope{}, testNow); !errors.Is(err, ErrFormat) {
		t.Fatal("oversized wire object accepted:", err)
	}
}

func TestCheckpointRollbackAndRepeat(t *testing.T) {
	authority, key, scope := testAuthority()
	meta := testMetadata(scope)
	accept := func(m metadata, a Authority) Object {
		t.Helper()
		object, err := Verify(signedMeta(t, m, key), a, scope, testNow)
		if err != nil {
			t.Fatal(err)
		}
		return object
	}
	object := accept(meta, authority)
	saved := object.Checkpoint()
	if advance, err := object.Compare(Checkpoint{}); !advance || err != nil {
		t.Fatal("first object rejected:", err)
	}
	if advance, err := object.Compare(saved); advance || err != nil {
		t.Fatal("identical repeat must not refresh freshness:", err)
	}
	meta.Sequence--
	if _, err := accept(meta, authority).Compare(saved); !errors.Is(err, ErrRollback) {
		t.Fatal("older response accepted:", err)
	}
	meta.Sequence++
	meta.Data = json.RawMessage(`{"label":"different"}`)
	if _, err := accept(meta, authority).Compare(saved); !errors.Is(err, ErrRollback) {
		t.Fatal("equal revision with different bytes accepted:", err)
	}
	meta.Sequence++
	if advance, err := accept(meta, authority).Compare(saved); !advance || err != nil {
		t.Fatal("new response rejected:", err)
	}
	saved.Scope.AccountScope = "another-account"
	if _, err := object.Compare(saved); !errors.Is(err, ErrScope) {
		t.Fatal("shared account checkpoint accepted:", err)
	}
	saved = object.Checkpoint()
	authority.Epoch = 2
	meta.Epoch = 2
	meta.Sequence = 1
	rotated := accept(meta, authority)
	if advance, err := rotated.Compare(saved); !advance || err != nil {
		t.Fatal("root-authorized new epoch rejected:", err)
	}
	if _, err := object.Compare(rotated.Checkpoint()); !errors.Is(err, ErrRollback) {
		t.Fatal("old epoch accepted after rotation:", err)
	}
}

func TestRejectAmbiguousEnvelope(t *testing.T) {
	authority, key, scope := testAuthority()
	raw := signedMeta(t, testMetadata(scope), key)
	cases := map[string][]byte{
		"duplicate":      append([]byte(`{"payloadType":"ignored",`), raw[1:]...),
		"wrong-case":     bytes.Replace(raw, []byte(`"payloadType"`), []byte(`"PayloadType"`), 1),
		"signature-case": bytes.Replace(raw, []byte(`"keyid"`), []byte(`"KeyID"`), 1),
		"unknown":        append([]byte(`{"unknown":1,`), raw[1:]...),
		"trailing":       append(bytes.Clone(raw), []byte(` {}`)...),
	}
	for name, invalid := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(invalid, authority, scope, testNow); err == nil {
				t.Fatal("ambiguous envelope accepted")
			}
		})
	}
}

func FuzzVerifyNeverPanics(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"payloadType":null,"payload":"","signatures":[]}`))
	authority, key, scope := testAuthority()
	payload, _ := json.Marshal(testMetadata(scope))
	sig := ed25519.Sign(key, preAuthEncoding(payloadType(Profile), payload))
	raw, _ := json.Marshal(signedEnvelope{payloadType(Profile), base64.StdEncoding.EncodeToString(payload), []wireSignature{{authority.KeyID, base64.StdEncoding.EncodeToString(sig)}}})
	f.Add(raw)
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Verify(data, authority, scope, testNow)
	})
}
