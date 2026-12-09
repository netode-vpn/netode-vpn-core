package main

import (
	"os"
	"path/filepath"
	"syscall"
)

func publicationLock(dir string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(dir, ".publish.lock"),
		os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, err
	}
	return func() { file.Close() }, nil
}

func syncDirectory(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func replaceManifest(from, to string) error { return os.Rename(from, to) }
