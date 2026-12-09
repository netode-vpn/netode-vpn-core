package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func publicationLock(dir string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(dir, ".publish.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	handle := windows.Handle(file.Fd())
	var offset windows.Overlapped
	err = windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, &offset)
	if err != nil {
		file.Close()
		return nil, err
	}
	return func() { file.Close() }, nil
}

// Manifest replacement is write-through on Windows. The appliance publisher
// uses Linux where the directory is explicitly synced before publication.
func syncDirectory(string) error { return nil }

func replaceManifest(from, to string) error {
	source, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(source, target, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
