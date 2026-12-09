//go:build linux

package main

import (
	"os"
	"syscall"
)

// The OS releases the lock on process death. A second publisher/check/init
// cannot race a counter read/write; health only reads atomic public state.
func lockCounter(path string) (func(), error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
