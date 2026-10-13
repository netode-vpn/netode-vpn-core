//go:build engine_singbox

// Package netapi is the narrow Android binding. The sing-box engine is also
// bound in the same AAR, but its classes are used only by the GPL service module.
package netapi

import (
	"netode.local/netcore/common/profile"

	_ "github.com/sagernet/gomobile/bind"
	"github.com/sagernet/sing-box/experimental/libbox"
)

func ComposeLabProfile(raw []byte) (string, error) { return profile.ComposeLab(raw) }

func Version() string { return libbox.Version() }
