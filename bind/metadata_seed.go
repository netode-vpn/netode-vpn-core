//go:build engine_singbox

package netapi

import (
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
)

func SeedMetadata(bundle, pinnedRoot, clock []byte) ([]byte, error) {
	pin, err := trust.DecodeRoot(pinnedRoot)
	if err != nil {
		return nil, err
	}
	var sample cache.Sample
	if envelope.DecodeStrict(clock, &sample) != nil {
		return nil, cache.ErrRequest
	}
	return cache.SeedMetadata(bundle, pin, sample)
}
