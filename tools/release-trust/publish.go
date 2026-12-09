package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
)

func releaseBundle(source, delegation []byte) ([]byte, error) {
	original, err := cache.DecodeMetadata(source)
	if err != nil {
		return nil, err
	}
	return json.Marshal(cache.MetadataBundle{
		V: 1, Roots: []json.RawMessage{}, Delegation: delegation, Bootstrap: original.Bootstrap,
	})
}

func checkNext(previous, candidate, rootBytes []byte, now time.Time) error {
	if len(previous) == 0 || bytes.Equal(previous, candidate) {
		return nil
	}
	root, err := trust.DecodeRoot(rootBytes)
	if err != nil {
		return err
	}
	sample := cache.Sample{Wall: now.Unix(), Boot: 1}
	state, err := cache.SeedMetadata(previous, root, sample)
	if err != nil {
		return fmt.Errorf("existing release feed rejected: %w", err)
	}
	defer clear(state)
	request, err := json.Marshal(map[string]any{
		"v": 2, "id": "release-publisher", "op": "install_metadata",
		"params": map[string]json.RawMessage{"bundle": candidate},
	})
	if err != nil {
		return err
	}
	result, err := cache.Apply(state, request, root, envelope.Scope{}, sample)
	clear(result.State)
	if err != nil {
		return fmt.Errorf("release feed update rejected: %w", err)
	}
	return nil
}

// Production invokes this command through one systemd unit. The last published
// object is the monotonic floor. Failed verification leaves it in place.
func replaceFeed(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".release-metadata-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	writeErr := temp.Chmod(0644)
	if writeErr == nil {
		_, writeErr = temp.Write(data)
	}
	if writeErr == nil {
		writeErr = temp.Sync()
	}
	if err := errors.Join(writeErr, temp.Close()); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

func runPublish(args []string) error {
	flags := flag.NewFlagSet("publish", flag.ContinueOnError)
	pin := flags.String("root", "", "approved public release root")
	hash := flags.String("root-sha256", "", "approved release root SHA-256")
	delegation := flags.String("delegation", "", "signed release delegation")
	source := flags.String("source", "", "local metadata file from the authorized bootstrap publisher")
	out := flags.String("out", "", "local public release metadata file")
	spki := flags.String("observed-spki", "", "approved release API SPKI SHA-256 in base64url")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *pin == "" || *hash == "" || *delegation == "" || *source == "" || *out == "" || *spki == "" || flags.NArg() != 0 {
		return errors.New("pass -root, -root-sha256, -delegation, -source, -out and -observed-spki")
	}
	root, err := readLimited(*pin, 8192)
	if err != nil {
		return err
	}
	signed, err := readLimited(*delegation, cache.MaxMetadataBytes)
	if err != nil {
		return err
	}
	origin, err := readLimited(*source, cache.MaxMetadataBytes)
	if err != nil {
		return err
	}
	candidate, err := releaseBundle(origin, signed)
	if err != nil {
		return err
	}
	now := time.Now()
	if _, err = verify(root, candidate, *hash, "backup-api.netode.xyz", *spki, now); err != nil {
		return err
	}
	previous, err := readLimited(*out, cache.MaxMetadataBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = checkNext(previous, candidate, root, now); err != nil {
		return err
	}
	if bytes.Equal(previous, candidate) {
		return nil
	}
	return replaceFeed(*out, candidate)
}
