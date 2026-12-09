// Validate the public inputs for an Android release without loading any private keys.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/internal/labfixture"
)

type receipt struct {
	RootSHA256          string `json:"root_sha256"`
	MetadataSHA256      string `json:"metadata_sha256"`
	RootVersion         uint64 `json:"current_root_version"`
	DelegationVersion   uint64 `json:"delegation_version"`
	DelegationExpiresAt int64  `json:"delegation_expires_at"`
	APIHost             string `json:"api_host"`
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func knownLabKey(id, key string) bool {
	if strings.HasPrefix(id, "lab-") {
		return true
	}
	public, err := envelope.DecodeBase64(key)
	if err != nil {
		return false
	}
	for seed := byte(50); seed <= 56; seed++ {
		if ed25519.PublicKey(public).Equal(labfixture.Key(seed).Public()) {
			return true
		}
	}
	return false
}

func checkRoot(root trust.Root) error {
	for _, key := range root.Keys {
		if knownLabKey(key.ID, key.PublicKey) {
			return errors.New("laboratory root key cannot authorize a release")
		}
	}
	return nil
}

func verify(rootBytes, bundle []byte, rootHash, host, observedPin string, now time.Time) (receipt, error) {
	actualHash := digest(rootBytes)
	if !strings.EqualFold(actualHash, rootHash) {
		return receipt{}, errors.New("root file does not match the independently approved SHA-256")
	}
	root, err := trust.DecodeRoot(rootBytes)
	if err != nil {
		return receipt{}, fmt.Errorf("invalid pinned root: %w", err)
	}
	if err := checkRoot(root); err != nil {
		return receipt{}, err
	}
	sample := cache.Sample{Wall: now.Unix(), Boot: 1}
	raw, err := cache.SeedMetadata(bundle, root, sample)
	if err != nil {
		return receipt{}, fmt.Errorf("Android bootstrap verification failed: %w", err)
	}
	defer clear(raw)

	nodes, manifest, err := cache.PrepareMobileFetch(raw, root, envelope.Scope{}, sample)
	if err != nil {
		return receipt{}, fmt.Errorf("fresh mobile bootstrap required: %w", err)
	}
	if len(nodes) != 0 || fetch.ValidateMobileRealm("production", "metadata", manifest.Edges) != nil {
		return receipt{}, errors.New("bootstrap is not usable in the production mobile realm")
	}
	matched := false
	for _, edge := range manifest.Edges {
		if edge.ServerName == host {
			for _, pin := range edge.Pins {
				if observedPin == "" || pin == observedPin {
					matched = true
				}
			}
		}
	}
	if !matched {
		return receipt{}, errors.New("signed bootstrap does not authorize the expected API host and pin")
	}

	var state cache.State
	if err := json.Unmarshal(raw, &state); err != nil || state.Delegation == nil {
		return receipt{}, errors.New("verified bootstrap did not retain its delegation")
	}
	current := root
	for _, rotation := range state.Roots {
		current, err = trust.Rotate(rotation.Raw, current, time.Unix(rotation.At, 0))
		if err != nil {
			return receipt{}, fmt.Errorf("invalid root rotation: %w", err)
		}
		if err := checkRoot(current); err != nil {
			return receipt{}, err
		}
	}
	delegation, _, err := trust.Verify(state.Delegation.Raw, current, now)
	if err != nil {
		return receipt{}, fmt.Errorf("current offline delegation required: %w", err)
	}
	for _, role := range delegation.Roles {
		if knownLabKey(role.KeyID, role.PublicKey) {
			return receipt{}, errors.New("offline delegation authorizes a laboratory signing key")
		}
	}
	return receipt{
		RootSHA256: actualHash, MetadataSHA256: digest(bundle), RootVersion: current.Version,
		DelegationVersion: delegation.Version, DelegationExpiresAt: delegation.ExpiresAt, APIHost: host,
	}, nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errors.New("trust input must be nonempty and fit the configured size limit")
	}
	return raw, nil
}

func run() error {
	pin := flag.String("root", "", "approved public root JSON")
	hash := flag.String("root-sha256", "", "independently approved SHA-256 of the root file")
	seed := flag.String("metadata", "", "signed production bootstrap metadata")
	host := flag.String("api-host", "backup-api.netode.xyz", "API TLS name expected in the signed manifest")
	spki := flag.String("observed-spki", "", "optional observed certificate SPKI SHA-256 (Base64url without padding)")
	flag.Parse()
	expected, err := hex.DecodeString(*hash)
	if *pin == "" || *seed == "" || *host == "" || err != nil || len(expected) != sha256.Size || flag.NArg() != 0 {
		return errors.New("pass -root, -root-sha256, -metadata and optionally -api-host and -observed-spki")
	}
	rootBytes, err := readLimited(*pin, 8192)
	if err != nil {
		return err
	}
	metadata, err := readLimited(*seed, cache.MaxMetadataBytes)
	if err != nil {
		return err
	}
	result, err := verify(rootBytes, metadata, *hash, *host, *spki, time.Now())
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "publish":
		err = runPublish(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "root":
		err = runRoot(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "delegate":
		err = runDelegate(os.Args[2:])
	default:
		err = run()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
