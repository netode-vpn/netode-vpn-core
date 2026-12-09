package update

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func testArtifact(body string) Artifact {
	return Artifact{
		PackageID: "xyz.netode.app", Channel: "direct", Platform: "android", ABI: "arm64-v8a",
		Version: "1.2.0", VersionCode: 12, MinSDK: 26, Size: int64(len(body)),
		SHA256:         fmt.Sprintf("%x", sha256.Sum256([]byte(body))),
		SigningLineage: []string{strings.Repeat("a", 64), strings.Repeat("b", 64)},
	}
}

func TestSelectCompatibleUpgrade(t *testing.T) {
	artifact := testArtifact("fake APK fixture")
	raw, _ := json.Marshal(map[string]any{"updates": []Artifact{artifact}})
	manifest, err := DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{artifact.PackageID, artifact.Channel, artifact.ABI, 11, 28, artifact.SigningLineage[0]}
	if selected, ok := manifest.Select(target); !ok || selected.VersionCode != 12 {
		t.Fatalf("compatible rotation was not offered: %v", selected)
	}
	wrongPackage := target
	wrongPackage.PackageID += ".other"
	wrongChannel := target
	wrongChannel.Channel = "play"
	wrongABI := target
	wrongABI.ABI = "x86"
	sameVersion := target
	sameVersion.VersionCode = 12
	newerVersion := target
	newerVersion.VersionCode = 13
	oldSDK := target
	oldSDK.SDK = 27
	wrongSigner := target
	wrongSigner.SignerSHA256 = strings.Repeat("c", 64)
	for _, unsupported := range []Target{wrongPackage, wrongChannel, wrongABI, sameVersion, newerVersion, oldSDK, wrongSigner} {
		if _, found := manifest.Select(unsupported); found {
			t.Errorf("incompatible target accepted: %+v", unsupported)
		}
	}
	oldSDK.SignerSHA256 = artifact.SigningLineage[1]
	if _, found := manifest.Select(oldSDK); !found {
		t.Fatal("API 27 update with same signing certificate should be allowed")
	}
}

func TestManifestRejectsAmbiguityAndUnboundedArtifact(t *testing.T) {
	valid := testArtifact("APK")
	oversized := valid
	oversized.Size = MaxAPKSize + 1
	duplicateSigner := valid
	duplicateSigner.SigningLineage = []string{valid.SigningLineage[0], valid.SigningLineage[0]}
	for _, entries := range [][]Artifact{{oversized}, {duplicateSigner}, {valid, valid}} {
		raw, _ := json.Marshal(map[string]any{"updates": entries})
		if _, err := DecodeManifest(raw); !errors.Is(err, ErrManifest) {
			t.Errorf("invalid manifest accepted: %v", err)
		}
	}
	if _, err := DecodeManifest([]byte(`{"updates":[]}`)); err != nil {
		t.Fatal("a signed withdrawal should be representable", err)
	}
}

func TestVerifyBytesRejectsTruncationTamperingAndTrailingData(t *testing.T) {
	const body = "fake APK fixture"
	artifact := testArtifact(body)
	if err := artifact.VerifyBytes(strings.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	for _, bytes := range []string{body[1:], "X" + body[1:], body + "X"} {
		if err := artifact.VerifyBytes(strings.NewReader(bytes)); !errors.Is(err, ErrAPK) {
			t.Errorf("invalid APK stream accepted: %v", err)
		}
	}
}
