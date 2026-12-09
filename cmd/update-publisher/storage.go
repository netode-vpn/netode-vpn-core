package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"netode.local/netcore/common/update"
)

const publicationName = "manifest-v1.json"

func openRegular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("publication requires regular files")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		file.Close()
		return nil, errors.New("publication file changed while opening")
	}
	return file, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	file, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("invalid publication input length")
	}
	return data, nil
}

func stageFile(dir, pattern string, write func(io.Writer) error) (string, error) {
	file, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	err = write(file)
	if err == nil {
		err = file.Chmod(0644)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		os.Remove(file.Name())
		return "", errors.Join(err, closeErr)
	}
	return file.Name(), nil
}

func stageAPK(dir, source string) (path, digest string, err error) {
	input, err := openRegular(source)
	if err != nil {
		return "", "", err
	}
	defer input.Close()
	hash := sha256.New()
	path, err = stageFile(dir, ".app-update-*.apk", func(output io.Writer) error {
		size, err := io.Copy(io.MultiWriter(output, hash), io.LimitReader(input, update.MaxAPKSize+1))
		if err == nil && (size == 0 || size > update.MaxAPKSize) {
			return update.ErrAPK
		}
		return err
	})
	return path, fmt.Sprintf("%x", hash.Sum(nil)), err
}

func verifyArtifact(path string, artifact update.Artifact) error {
	file, err := openRegular(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return artifact.VerifyBytes(file)
}

func writeManifest(dir string, raw []byte) error {
	stage, err := stageFile(dir, ".app-update-*.json", func(out io.Writer) error {
		_, err := out.Write(raw)
		return err
	})
	if err != nil {
		return err
	}
	defer os.Remove(stage)
	if err := replaceManifest(stage, filepath.Join(dir, publicationName)); err != nil {
		return err
	}
	return syncDirectory(dir)
}
