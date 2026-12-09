// Package netapi is the narrow cross-engine Android/mobile binding.
// Concrete engine implementations are selected via build tags
// (engine_singbox vs engine_xray) in bind/engine_singbox.go and bind/engine_xray.go.
package netapi

import (
	"encoding/json"
	"errors"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/engine"
)

func ComposeLabProfile(raw []byte) (string, error) { return profile.ComposeLab(raw) }

func Version() string {
	eng, err := engine.Default()
	if err != nil {
		return ""
	}
	return eng.Version()
}

func ValidateCoreRequest(raw []byte) ([]byte, error) {
	request, err := cache.ParseRequest(raw)
	if err != nil {
		return nil, errors.New(cache.Code(err))
	}
	return json.Marshal(request)
}

func CoreTransaction(state, request, pinnedRoot, sessionScope, clock []byte) ([]byte, error) {
	root, err := trust.DecodeRoot(pinnedRoot)
	if err != nil {
		return nil, errors.New("TRUST_UNCONFIGURED")
	}
	var scope envelope.Scope
	var sample cache.Sample
	if envelope.DecodeStrict(sessionScope, &scope) != nil || envelope.DecodeStrict(clock, &sample) != nil {
		return nil, errors.New("INVALID_CONTEXT")
	}
	result, err := cache.Apply(state, request, root, scope, sample)
	if err != nil {
		return nil, errors.New(cache.Code(err))
	}
	return json.Marshal(result)
}

func CacheScopeTag(raw []byte) ([]byte, error) { return cache.ScopeTag(raw) }
