//go:build linux || android || darwin

package tun

import (
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
)

// NewFromFD attaches a gVisor netstack directly to an OS-provided TUN file descriptor.
func NewFromFD(fd int, opts Options, handler Handler) (*Stack, error) {
	if fd < 0 {
		return nil, fmt.Errorf("%w: negative fd %d", ErrInvalidOptions, fd)
	}
	if opts.MTU == 0 {
		opts.MTU = 1400
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("set nonblock on tun fd: %w", err)
	}
	ep, err := fdbased.New(&fdbased.Options{
		FDs:               []int{fd},
		MTU:               opts.MTU,
		RXChecksumOffload: true,
	})
	if err != nil {
		return nil, fmt.Errorf("create fdbased endpoint: %w", err)
	}
	return NewFromLinkEndpoint(ep, opts, handler)
}
