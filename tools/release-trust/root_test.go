package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
)

func pemPublic(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestRootFromPublicCustodianKeys(t *testing.T) {
	first, err := rootPublicKey("owner-a", pemPublic(t, testKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	second, err := rootPublicKey("owner-b", pemPublic(t, testKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expires := now.Add(24 * time.Hour)
	raw, err := firstRoot([]trust.Key{second, first}, 2, expires, now)
	if err != nil {
		t.Fatal(err)
	}
	ordered, err := firstRoot([]trust.Key{first, second}, 2, expires, now)
	if err != nil || !bytes.Equal(raw, ordered) {
		t.Fatal("same public keys must produce the same root bytes")
	}
	root, err := trust.DecodeRoot(raw)
	if err != nil || root.Threshold != 2 || root.Version != 1 || root.Keys[0] != first {
		t.Fatalf("unexpected canonical root: %+v, %v", root, err)
	}
}

func TestRootRejectsPrivateRepeatedAndLabKeys(t *testing.T) {
	key := testKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := rootPublicKey("owner-a", privatePEM); err == nil {
		t.Fatal("private PEM was accepted as a public root input")
	}
	public := pemPublic(t, key)
	first, err := rootPublicKey("owner-a", public)
	if err != nil {
		t.Fatal(err)
	}
	second, err := rootPublicKey("owner-b", public)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expires := now.Add(time.Hour)
	if _, err := firstRoot([]trust.Key{first, second}, 2, expires, now); err == nil {
		t.Fatal("same key counted twice under separate ids")
	}
	lab, err := rootPublicKey("not-lab", pemPublic(t, labfixture.Key(50)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := firstRoot([]trust.Key{first, lab}, 2, expires, now); err == nil {
		t.Fatal("renamed laboratory key was accepted")
	}
	if _, err := firstRoot([]trust.Key{first}, 2, expires, now); err == nil {
		t.Fatal("unreachable threshold was accepted")
	}
}
