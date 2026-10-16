//go:build engine_singbox

package netapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/internal/labfixture"
	"testing"
	"time"
)

type slowCertificates struct{ certificate string }

func (p slowCertificates) ProtectNode(int32) error { return nil }
func (p slowCertificates) Proof(string, string, string, string) (string, error) {
	return "test-proof", nil
}
func (p slowCertificates) Certificates() string {
	time.Sleep(6200 * time.Millisecond)
	return p.certificate
}

func TestMobileValidationIncludesCertificateLoadingTime(t *testing.T) {
	start := time.Now()
	sample := cache.Sample{Wall: start.Unix(), Elapsed: 1000, Boot: 1}
	enc := base64.RawURLEncoding.EncodeToString
	manifest := fetch.Manifest{V: 1, Edges: []fetch.Edge{{ID: "api", ServerName: "api.example", Addresses: []string{"192.0.2.30"}, Pins: []string{enc(make([]byte, 32))}}}}
	digest, _ := fetch.IdentityDigest(manifest)
	state, err := cache.Apply(nil, labfixture.Request("trust", "install_trust", map[string]any{"envelope": json.RawMessage(labfixture.DelegationWithAPI(start, 2, nil, digest))}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	state, err = cache.Apply(state.State, labfixture.Request("bootstrap", "install_bootstrap", map[string]any{"envelope": json.RawMessage(labfixture.Bootstrap(start, 1, manifest))}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, NotBefore: start.Add(-time.Hour), NotAfter: start.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(value any) []byte {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	thumb := labfixture.Scope().DeviceKeyThumbprint
	request := fetch.MobileRequest{Operation: "password_login", Email: "test@example.org", Password: "test-password", Subscription: "1", Idempotency: "abcdefghijklmnop"}
	session, err := NewProductionMobileSession(state.State, marshal(request), marshal(labfixture.Root()), marshal(labfixture.Scope()), marshal(labfixture.Scope()), marshal(sample), thumb, slowCertificates{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Cancel()
	now := time.Now().Unix()
	header := enc(marshal(map[string]any{"typ": "at+jwt", "alg": "EdDSA", "kid": "mobile-session-v1"}))
	claims := enc(marshal(map[string]any{"iss": "urn:netode:mobile-api", "aud": "netode-mobile-profile", "sub": "1", "sid": enc(make([]byte, 32)), "iat": now, "exp": now + 300, "scope": "profile:read", "cnf": map[string]string{"jkt": thumb}}))
	body := marshal(map[string]any{"access_token": header + "." + claims + "." + enc(make([]byte, 64)), "refresh_token": enc(make([]byte, 32)), "token_type": "DPoP", "expires_in": 300})
	if err := session.client.Validate(body, profile.Endpoint{}); err != nil {
		t.Fatal("fresh token rejected after slow CA loading", err)
	}
}
