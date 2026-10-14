//go:build engine_singbox

// Package netapi is the narrow Android binding. The sing-box engine is also
// bound in the same AAR, but its classes are used only by the GPL service module.
package netapi

import (
	"encoding/json"
	"errors"
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"

	_ "github.com/sagernet/gomobile/bind"
	"github.com/sagernet/sing-box/experimental/libbox"
)

func ComposeLabProfile(raw []byte) (string, error) { return profile.ComposeLab(raw) }

func Version() string { return libbox.Version() }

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
