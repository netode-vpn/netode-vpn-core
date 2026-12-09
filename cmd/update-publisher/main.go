// update-publisher stages pre-signed Android releases without private signing keys.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/common/update"
)

type publication struct {
	Output     string
	APKPaths   []string
	Root       trust.Root
	Metadata   cache.MetadataBundle
	Signed     []byte
	Now        func() time.Time
	InspectAPK func(context.Context, string, update.Artifact) error
}

func publish(ctx context.Context, release publication) error {
	candidate, manifest, err := verifyManifest(release.Root, release.Metadata, release.Signed, release.Now())
	if err != nil {
		return fmt.Errorf("update manifest rejected: %w", err)
	}
	if err := os.MkdirAll(release.Output, 0755); err != nil {
		return err
	}
	unlock, err := publicationLock(release.Output)
	if err != nil {
		return fmt.Errorf("cannot lock publication: %w", err)
	}
	defer unlock()

	prior, err := readBounded(filepath.Join(release.Output, publicationName), envelope.MaxEnvelopeBytes)
	var floor envelope.Checkpoint
	if err == nil {
		floor, err = publishedCheckpoint(prior)
		if err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	changed, err := candidate.Compare(floor)
	if err != nil {
		return err
	}

	artifacts := manifest.Artifacts()
	staged := make(map[string]string, len(release.APKPaths))
	for _, source := range release.APKPaths {
		if err := ctx.Err(); err != nil {
			return err
		}
		path, digest, err := stageAPK(release.Output, source)
		if err != nil {
			return err
		}
		defer os.Remove(path)
		if _, duplicate := staged[digest]; duplicate || !slices.ContainsFunc(artifacts, func(a update.Artifact) bool {
			return a.SHA256 == digest
		}) {
			return errors.New("duplicate APK or APK not declared in signed manifest")
		}
		staged[digest] = path
	}

	links := make(map[string]string)
	for _, artifact := range artifacts {
		path := filepath.Join(release.Output, artifact.SHA256+".apk")
		_, statErr := os.Lstat(path)
		switch {
		case errors.Is(statErr, os.ErrNotExist):
			stage := staged[artifact.SHA256]
			if stage == "" {
				return errors.New("signed manifest refers to a missing APK")
			}
			links[path] = stage
			path = stage
		case statErr != nil:
			return statErr
		}
		if err := verifyArtifact(path, artifact); err != nil {
			return fmt.Errorf("APK digest or size validation failed: %w", err)
		}
		if err := release.InspectAPK(ctx, path, artifact); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !release.Now().Before(candidate.ExpiresAt()) {
		return envelope.ErrTime
	}
	for target, material := range links {
		if err := os.Link(material, target); err != nil {
			return fmt.Errorf("could not publish immutable APK: %w", err)
		}
	}
	if err := syncDirectory(release.Output); err != nil {
		return err
	}
	if !changed && bytes.Equal(prior, release.Signed) {
		return nil
	}
	return writeManifest(release.Output, release.Signed)
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("update-publisher", flag.ContinueOnError)
	rootPath := flags.String("root", "", "public pinned root JSON")
	metadataPath := flags.String("metadata", "", "current public metadata bundle with root rotations and update-role delegation")
	manifestPath := flags.String("manifest", "", "pre-signed update envelope")
	outDir := flags.String("out", "", "canonical public updates directory")
	sdkPath := flags.String("build-tools", "", "pinned Android SDK build-tools directory")
	lab := flags.Bool("lab", false, "permit debuggable APKs only for isolated xyz.netode.app.qa packages")
	var apks []string
	flags.Func("apk", "input APK path, repeat for each new file", func(path string) error {
		apks = append(apks, path)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *rootPath == "" || *metadataPath == "" || *manifestPath == "" || *outDir == "" ||
		*sdkPath == "" || len(apks) > 32 {
		return errors.New("expected --root, --metadata, --manifest, --out and --build-tools")
	}
	rootRaw, err := readBounded(*rootPath, envelope.MaxEnvelopeBytes)
	if err != nil {
		return err
	}
	root, err := trust.DecodeRoot(rootRaw)
	if err != nil {
		return err
	}
	metaRaw, err := readBounded(*metadataPath, cache.MaxMetadataBytes)
	if err != nil {
		return err
	}
	meta, err := cache.DecodeMetadata(metaRaw)
	if err != nil {
		return err
	}
	signed, err := readBounded(*manifestPath, envelope.MaxEnvelopeBytes)
	if err != nil {
		return err
	}
	sdk, err := filepath.Abs(*sdkPath)
	if err != nil {
		return err
	}
	return publish(ctx, publication{
		Output: *outDir, APKPaths: apks, Root: root, Metadata: meta, Signed: signed, Now: time.Now,
		InspectAPK: func(ctx context.Context, path string, artifact update.Artifact) error {
			return checkAPK(ctx, path, sdk, artifact, *lab)
		},
	})
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Android update publication verified")
}
