package main

import (
	"context"
	_ "embed"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"netode.local/netcore/common/update"
)

//go:embed ApkCertificates.java
var certificateSource []byte

var (
	packageLine = regexp.MustCompile(`(?m)^package: name='([^']+)' versionCode='([0-9]+)' versionName='([^']*)'`)
	minSDKLine  = regexp.MustCompile(`(?m)^minSdkVersion:'([0-9]+)'\s*$`)
	nativeLine  = regexp.MustCompile(`(?m)^native-code: ([^\r\n]+)`)
	nativeABI   = regexp.MustCompile(`'([^']+)'`)
	directFlag  = regexp.MustCompile(`(?m)android:name\([^\r\n]+\)="xyz\.netode\.direct_updates"[^\r\n]*\r?\n[^\r\n]*android:value\([^\r\n]+\)=true(?:\s|$)`)
)

func checkAPK(ctx context.Context, apk, buildTools string, artifact update.Artifact, lab bool) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	aapt := filepath.Join(buildTools, "aapt2")
	if runtime.GOOS == "windows" {
		aapt += ".exe"
	}
	output, err := exec.CommandContext(ctx, aapt, "dump", "badging", apk).Output()
	if err != nil {
		return errors.New("cannot inspect APK with aapt2")
	}
	pkg, sdk, native := packageLine.FindAllSubmatch(output, -1), minSDKLine.FindAllSubmatch(output, -1), nativeLine.FindAllSubmatch(output, -1)
	if len(pkg) != 1 || len(sdk) != 1 || len(native) != 1 ||
		string(pkg[0][1]) != artifact.PackageID || string(pkg[0][2]) != strconv.FormatInt(artifact.VersionCode, 10) ||
		string(pkg[0][3]) != artifact.Version || string(sdk[0][1]) != strconv.Itoa(artifact.MinSDK) {
		return errors.New("APK package, version, minimum SDK or ABI metadata mismatch")
	}
	hasABI := false
	for _, abi := range nativeABI.FindAllSubmatch(native[0][1], -1) {
		hasABI = hasABI || string(abi[1]) == artifact.ABI
	}
	badging := string(output)
	if !hasABI || !strings.Contains(badging, "uses-permission: name='android.permission.REQUEST_INSTALL_PACKAGES'") ||
		(strings.Contains(badging, "application-debuggable") && (!lab || !strings.HasPrefix(artifact.PackageID, "xyz.netode.app.qa."))) {
		return errors.New("APK ABI, direct distribution or debug policy mismatch")
	}
	xml, err := exec.CommandContext(ctx, aapt, "dump", "xmltree", "--file", "AndroidManifest.xml", apk).Output()
	if err != nil || !directFlag.Match(xml) {
		return errors.New("APK direct-update metadata is missing")
	}
	work, err := os.MkdirTemp("", "netode-update-apksig-")
	if err != nil {
		return err
	}
	defer os.Remove(work)
	source := filepath.Join(work, "ApkCertificates.java")
	defer os.Remove(source)
	if err := os.WriteFile(source, certificateSource, 0600); err != nil {
		return err
	}
	jar := filepath.Join(buildTools, "lib", "apksigner.jar")
	certificates, err := exec.CommandContext(ctx, "java", "--class-path", jar, source, apk, strconv.Itoa(artifact.MinSDK)).Output()
	if err != nil {
		return errors.New("APK cryptographic signature verification failed")
	}
	if !slices.Equal(strings.Fields(string(certificates)), artifact.SigningLineage) {
		return errors.New("APK signing lineage differs from signed manifest")
	}
	return nil
}
