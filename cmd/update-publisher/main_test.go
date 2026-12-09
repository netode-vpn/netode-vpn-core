package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/common/update"
	"netode.local/netcore/internal/labfixture"
)

func TestPublishArtifactsBeforeManifestAndKeepRollbackFloor(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("publication uses the Linux or Windows filesystem lock")
	}
	now := time.Unix(1784548800, 0)
	key := labfixture.Key(61)
	role := trust.Role{KeyID: "lab-update", Kind: envelope.Update, Epoch: 1, MaxSequence: 1000,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		NotBefore: now.Unix() - 60, NotAfter: now.Unix() + 3600}
	signed := func(seq int, artifacts ...update.Artifact) []byte {
		if artifacts == nil {
			artifacts = []update.Artifact{}
		}
		return labfixture.Sign(signedType, map[string]any{
			"v": 1, "type": envelope.Update, "kid": role.KeyID, "alg": "Ed25519", "epoch": 1, "seq": seq,
			"issued_at": now.Unix(), "expires_at": now.Unix() + 900, "scope": envelope.Scope{},
			"data": map[string]any{"updates": artifacts},
		}, []string{role.KeyID}, []ed25519.PrivateKey{key})
	}
	ctx := context.Background()
	public := filepath.Join(t.TempDir(), "updates")
	published := filepath.Join(public, publicationName)
	const apkBody = "package fixture bytes"
	apk := filepath.Join(t.TempDir(), "v2.apk")
	if err := os.WriteFile(apk, []byte(apkBody), 0600); err != nil {
		t.Fatal(err)
	}
	artifact := update.Artifact{PackageID: "xyz.netode.app", Channel: "direct", Platform: "android", ABI: "arm64-v8a",
		Version: "2.0", VersionCode: 2, MinSDK: 26, Size: int64(len(apkBody)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(apkBody))),
		SigningLineage: []string{strings.Repeat("a", 64)}}
	first := signed(2, artifact)
	release := publication{Output: public, Root: labfixture.Root(), APKPaths: []string{apk},
		Metadata: cache.MetadataBundle{Delegation: labfixture.DelegationWithAPIAndRole(now, 1, nil, "", &role)},
		Signed:   first, Now: func() time.Time { return now },
		InspectAPK: func(context.Context, string, update.Artifact) error {
			if _, err := os.Stat(published); !errors.Is(err, os.ErrNotExist) {
				t.Error("manifest was exposed before package inspection")
			}
			return nil
		}}
	if err := publish(ctx, release); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(public, artifact.SHA256+".apk")
	if got, err := os.ReadFile(app); err != nil || string(got) != apkBody {
		t.Fatalf("immutable APK was not written: %v", err)
	}
	expectManifest := func(want []byte) {
		t.Helper()
		if data, err := os.ReadFile(published); err != nil || string(data) != string(want) {
			t.Fatalf("unexpected manifest on disk: %v", err)
		}
	}
	expectManifest(first)
	release.APKPaths = nil
	release.InspectAPK = func(context.Context, string, update.Artifact) error { return nil }
	if err := publish(ctx, release); err != nil {
		t.Fatal("retry failed", err)
	}
	release.Signed = signed(3, artifact)
	release.InspectAPK = func(context.Context, string, update.Artifact) error { return errors.New("wrong signing certificate") }
	if err := publish(ctx, release); err == nil {
		t.Fatal("invalid APK was published")
	}
	expectManifest(first)
	release.Signed = signed(1)
	if err := publish(ctx, release); !errors.Is(err, envelope.ErrRollback) {
		t.Fatal("rollback was accepted", err)
	}
	release.Signed = signed(2)
	if err := publish(ctx, release); !errors.Is(err, envelope.ErrRollback) {
		t.Fatal("conflicting manifest reused the same sequence", err)
	}
	release.Signed = signed(4)
	if err := publish(ctx, release); err != nil {
		t.Fatal("withdrawal failed", err)
	}
	expectManifest(release.Signed)
	if _, err := os.Stat(app); err != nil {
		t.Fatal("withdrawal broke an already issued download", err)
	}
	unlock, err := publicationLock(public)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := publish(ctx, release); err == nil {
		t.Fatal("a second publisher acquired the lock")
	}
}
