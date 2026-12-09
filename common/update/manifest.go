// Package update validates the authenticated contents of a direct Android update.
package update

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"

	"netode.local/netcore/common/envelope"
)

const MaxAPKSize = 512 << 20
const maxVersionCode = 1<<31 - 1

var (
	ErrManifest = errors.New("invalid Android update manifest")
	ErrAPK      = errors.New("Android update artifact does not match manifest")
	packageID   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	versionName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
)

type Artifact struct {
	PackageID      string   `json:"package_id"`
	Channel        string   `json:"channel"`
	Platform       string   `json:"platform"`
	ABI            string   `json:"abi"`
	Version        string   `json:"version"`
	VersionCode    int64    `json:"version_code"`
	MinSDK         int      `json:"min_sdk"`
	Size           int64    `json:"size"`
	SHA256         string   `json:"sha256"`
	SigningLineage []string `json:"signing_lineage"` // oldest to current, DER certificate SHA-256
}

type Target struct {
	PackageID    string `json:"package_id"`
	Channel      string `json:"channel"`
	ABI          string `json:"abi"`
	VersionCode  int64  `json:"version_code"`
	SDK          int    `json:"sdk"`
	SignerSHA256 string `json:"signer_sha256"`
}

func DecodeTarget(raw []byte) (Target, error) {
	var target Target
	if envelope.ExactMembers(raw, "package_id", "channel", "abi", "version_code", "sdk", "signer_sha256") != nil ||
		envelope.DecodeStrict(raw, &target) != nil || !validTarget(target) {
		return Target{}, ErrManifest
	}
	return target, nil
}

func validTarget(t Target) bool {
	return validRelease(t.PackageID, t.Channel, t.ABI, t.VersionCode, t.SDK) && digest(t.SignerSHA256)
}

func validRelease(id, channel, abi string, code int64, sdk int) bool {
	return channel == "direct" && len(id) <= 255 && packageID.MatchString(id) &&
		validABI(abi) && code > 0 && code <= maxVersionCode && sdk >= 26 && sdk <= 999
}

func validABI(abi string) bool {
	return abi == "arm64-v8a" || abi == "armeabi-v7a" || abi == "x86_64" || abi == "x86"
}

func digest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func validLineage(lineage []string) bool {
	if len(lineage) < 1 || len(lineage) > 8 {
		return false
	}
	for i, signer := range lineage {
		if !digest(signer) || slices.Contains(lineage[:i], signer) {
			return false
		}
	}
	return true
}

func (a Artifact) valid() bool {
	return a.Platform == "android" && validRelease(a.PackageID, a.Channel, a.ABI, a.VersionCode, a.MinSDK) &&
		versionName.MatchString(a.Version) && a.Size > 0 && a.Size <= MaxAPKSize &&
		digest(a.SHA256) && validLineage(a.SigningLineage)
}

type Manifest struct{ updates []Artifact }

func (m Manifest) Artifacts() []Artifact {
	artifacts := slices.Clone(m.updates)
	for i := range artifacts {
		artifacts[i].SigningLineage = slices.Clone(artifacts[i].SigningLineage)
	}
	return artifacts
}

func DecodeManifest(raw []byte) (Manifest, error) {
	var fields struct {
		Updates []json.RawMessage `json:"updates"`
	}
	if len(raw) > envelope.MaxPayloadBytes || envelope.ExactMembers(raw, "updates") != nil ||
		envelope.DecodeStrict(raw, &fields) != nil || fields.Updates == nil || len(fields.Updates) > 32 {
		return Manifest{}, ErrManifest
	}
	manifest := Manifest{updates: make([]Artifact, 0, len(fields.Updates))}
	seen := make(map[[3]string]bool)
	for _, item := range fields.Updates {
		var artifact Artifact
		if envelope.ExactMembers(item, "package_id", "channel", "platform", "abi", "version", "version_code",
			"min_sdk", "size", "sha256", "signing_lineage") != nil ||
			envelope.DecodeStrict(item, &artifact) != nil || !artifact.valid() {
			return Manifest{}, ErrManifest
		}
		key := [3]string{artifact.PackageID, artifact.Channel, artifact.ABI}
		if seen[key] {
			return Manifest{}, ErrManifest
		}
		seen[key] = true
		manifest.updates = append(manifest.updates, artifact)
	}
	return manifest, nil
}

func (m Manifest) Select(target Target) (Artifact, bool) {
	if !validTarget(target) {
		return Artifact{}, false
	}
	for _, artifact := range m.updates {
		if artifact.PackageID == target.PackageID && artifact.Channel == target.Channel && artifact.ABI == target.ABI &&
			artifact.VersionCode > target.VersionCode && artifact.MinSDK <= target.SDK && artifact.signerCompatible(target) {
			artifact.SigningLineage = slices.Clone(artifact.SigningLineage)
			return artifact, true
		}
	}
	return Artifact{}, false
}

func (a Artifact) signerCompatible(target Target) bool {
	if target.SDK < 28 {
		return a.SigningLineage[len(a.SigningLineage)-1] == target.SignerSHA256
	}
	return slices.Contains(a.SigningLineage, target.SignerSHA256)
}

// VerifyBytes checks a complete download before any package or installer work.
// It reads at most one byte beyond the signed size.
func (a Artifact) VerifyBytes(src io.Reader) error {
	if !a.valid() {
		return ErrManifest
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(src, a.Size+1))
	if err != nil {
		return err
	}
	if size != a.Size || hex.EncodeToString(hash.Sum(nil)) != a.SHA256 {
		return ErrAPK
	}
	return nil
}

// APKPath addresses one immutable artifact on the root-authorized API edges.
func (a Artifact) APKPath() (string, error) {
	if !a.valid() {
		return "", ErrManifest
	}
	return "/api/m/v1/app/apk/" + a.SHA256 + ".apk", nil
}
