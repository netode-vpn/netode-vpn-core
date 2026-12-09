package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/trust"
)

type detachedSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// This coordinates public files only. A custodian signs the resulting PAE bytes
// locally with an offline key and returns only the detached signature.
func unsignedDelegation(rootBytes, payload, manifestBytes []byte, approvedHash string, now time.Time) (trust.Root, []byte, error) {
	if !strings.EqualFold(digest(rootBytes), approvedHash) {
		return trust.Root{}, nil, errors.New("root file does not match the independently approved SHA-256")
	}
	root, err := trust.DecodeRoot(rootBytes)
	if err != nil {
		return trust.Root{}, nil, err
	}
	if err := checkRoot(root); err != nil {
		return trust.Root{}, nil, err
	}
	var d trust.Delegation
	if envelope.DecodeStrict(payload, &d) != nil ||
		envelope.ExactMembers(payload, "v", "type", "version", "root_version", "issued_at", "expires_at", "roles", "revoked", "api_identity_sha256") != nil ||
		d.V != 1 || d.Type != "delegation" || d.Version == 0 || d.RootVersion != root.Version ||
		d.IssuedAt <= 0 || d.IssuedAt > now.Unix() || d.ExpiresAt <= now.Unix() || d.ExpiresAt > root.ExpiresAt ||
		d.Roles == nil || d.Revoked == nil {
		return trust.Root{}, nil, errors.New("invalid or expired delegation draft for the approved root")
	}
	var manifest fetch.Manifest
	if envelope.DecodeStrict(manifestBytes, &manifest) != nil || manifest.V != 1 ||
		fetch.ValidateMobileRealm("production", "metadata", manifest.Edges) != nil {
		return trust.Root{}, nil, errors.New("invalid production API manifest")
	}
	identity, err := fetch.IdentityDigest(manifest)
	if err != nil || identity != d.APIIdentityDigest {
		return trust.Root{}, nil, errors.New("delegation draft does not authorize the reviewed TLS names and pins")
	}
	for _, role := range d.Roles {
		if knownLabKey(role.KeyID, role.PublicKey) {
			return trust.Root{}, nil, errors.New("delegation draft authorizes a laboratory signing key")
		}
	}
	return root, envelope.PAE(trust.DelegationType, payload), nil
}

func assembleDelegation(root trust.Root, payload []byte, signatures []detachedSignature, now time.Time) ([]byte, error) {
	if len(signatures) < root.Threshold || len(signatures) > len(root.Keys) {
		return nil, errors.New("detached signatures must satisfy the approved root threshold")
	}
	keys := make(map[string]ed25519.PublicKey, len(root.Keys))
	for _, key := range root.Keys {
		raw, err := envelope.DecodeBase64(key.PublicKey)
		if err != nil {
			return nil, err
		}
		keys[key.ID] = ed25519.PublicKey(raw)
	}
	seen := make(map[string]bool, len(signatures))
	pae := envelope.PAE(trust.DelegationType, payload)
	for _, signature := range signatures {
		key := keys[signature.KeyID]
		sig, err := base64.StdEncoding.Strict().DecodeString(signature.Sig)
		if key == nil || seen[signature.KeyID] || err != nil || !ed25519.Verify(key, pae, sig) {
			return nil, errors.New("detached signature does not match a distinct approved root key")
		}
		seen[signature.KeyID] = true
	}
	raw, err := json.Marshal(struct {
		Type       string              `json:"payloadType"`
		Payload    string              `json:"payload"`
		Signatures []detachedSignature `json:"signatures"`
	}{trust.DelegationType, base64.StdEncoding.EncodeToString(payload), signatures})
	if err != nil {
		return nil, err
	}
	if _, _, err = trust.Verify(raw, root, now); err != nil {
		return nil, fmt.Errorf("signed delegation rejected: %w", err)
	}
	return raw, nil
}

func writeNew(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	return file.Sync()
}

func runDelegate(args []string) error {
	flags := flag.NewFlagSet("delegate", flag.ContinueOnError)
	pin := flags.String("root", "", "approved public root JSON")
	hash := flags.String("root-sha256", "", "independently approved SHA-256 of the root file")
	draft := flags.String("payload", "", "reviewed unsigned delegation JSON")
	manifest := flags.String("manifest", "", "reviewed public API manifest")
	out := flags.String("out", "", "new output file for signing bytes or a verified DSSE envelope")
	var paths []string
	flags.Func("signature", "detached signature JSON; repeat for each custodian", func(value string) error {
		paths = append(paths, value)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *pin == "" || *hash == "" || *draft == "" || *manifest == "" || *out == "" || flags.NArg() != 0 {
		return errors.New("pass -root, -root-sha256, -payload, -manifest and -out")
	}
	rootBytes, err := readLimited(*pin, 8192)
	if err != nil {
		return err
	}
	payload, err := readLimited(*draft, envelope.MaxPayloadBytes)
	if err != nil {
		return err
	}
	manifestBytes, err := readLimited(*manifest, envelope.MaxPayloadBytes)
	if err != nil {
		return err
	}
	now := time.Now()
	root, data, err := unsignedDelegation(rootBytes, payload, manifestBytes, *hash, now)
	if err != nil {
		return err
	}
	if len(paths) != 0 {
		signatures := make([]detachedSignature, 0, len(paths))
		for _, path := range paths {
			raw, err := readLimited(path, 2048)
			if err != nil {
				return err
			}
			var signature detachedSignature
			if envelope.DecodeStrict(raw, &signature) != nil || envelope.ExactMembers(raw, "keyid", "sig") != nil {
				return errors.New("invalid detached signature JSON")
			}
			signatures = append(signatures, signature)
		}
		data, err = assembleDelegation(root, payload, signatures, now)
		if err != nil {
			return err
		}
	}
	if err := writeNew(*out, data); err != nil {
		return err
	}
	fmt.Printf("SHA-256 %s\n", digest(data))
	return nil
}
