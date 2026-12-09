//go:build !linux && !android && !darwin

package tun

// NewFromFD returns ErrUnsupportedPlatform on non-Unix platforms (e.g. Windows unit tests).
// Use NewFromLinkEndpoint with channel.Endpoint for cross-platform tests.
func NewFromFD(fd int, opts Options, handler Handler) (*Stack, error) {
	if fd < 0 {
		return nil, ErrInvalidOptions
	}
	return nil, ErrUnsupportedPlatform
}
