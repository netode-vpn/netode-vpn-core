package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"sort"
	"strings"
	"time"

	"netode.local/netcore/common/trust"
)

func rootPublicKey(id string, raw []byte) (trust.Key, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 ||
		len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN PUBLIC KEY-----")) {
		return trust.Key{}, errors.New("expected one Ed25519 PUBLIC KEY PEM file")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return trust.Key{}, fmt.Errorf("could not parse public key: %w", err)
	}
	public, ok := key.(ed25519.PublicKey)
	if !ok {
		return trust.Key{}, errors.New("root keys must use Ed25519")
	}
	return trust.Key{ID: id, PublicKey: base64.RawURLEncoding.EncodeToString(public)}, nil
}

func firstRoot(keys []trust.Key, threshold int, expires, now time.Time) ([]byte, error) {
	if expires.Unix() <= now.Unix() {
		return nil, errors.New("root expiration must be in the future")
	}
	keys = append([]trust.Key(nil), keys...)
	sort.Slice(keys, func(i, j int) bool { return keys[i].ID < keys[j].ID })
	root := trust.Root{
		V: 1, Type: "root", Version: 1, ExpiresAt: expires.Unix(), Threshold: threshold, Keys: keys,
	}
	if err := root.Validate(); err != nil {
		return nil, fmt.Errorf("invalid root key set or threshold: %w", err)
	}
	if err := checkRoot(root); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func runRoot(args []string) error {
	flags := flag.NewFlagSet("root", flag.ContinueOnError)
	expires := flags.String("expires", "", "agreed expiration as RFC 3339")
	threshold := flags.Int("threshold", 0, "agreed number of distinct signatures required")
	out := flags.String("out", "", "path for a new public root.json")
	var keyFiles []string
	flags.Func("public-key", "custodian-id=path-to-public-PEM; repeat for each custodian", func(value string) error {
		keyFiles = append(keyFiles, value)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	deadline, err := time.Parse(time.RFC3339, *expires)
	if err != nil || *threshold == 0 || *out == "" || len(keyFiles) == 0 || len(keyFiles) > 8 || flags.NArg() != 0 {
		return errors.New("pass -expires, -threshold, -out and one -public-key custodian-id=path per custodian")
	}
	keys := make([]trust.Key, 0, len(keyFiles))
	for _, entry := range keyFiles {
		id, path, ok := strings.Cut(entry, "=")
		if !ok || id == "" || path == "" {
			return errors.New("each -public-key must be custodian-id=path-to-public-PEM")
		}
		raw, err := readLimited(path, 8192)
		if err != nil {
			return err
		}
		key, err := rootPublicKey(id, raw)
		if err != nil {
			return fmt.Errorf("root key %q: %w", id, err)
		}
		keys = append(keys, key)
	}
	data, err := firstRoot(keys, *threshold, deadline, time.Now())
	if err != nil {
		return err
	}
	if err := writeNew(*out, data); err != nil {
		return err
	}
	fmt.Printf("SHA-256 %s\n", digest(data))
	return nil
}
