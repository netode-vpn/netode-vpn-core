package netapi

import (
	"context"
	"encoding/json"
	"net"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/engine"
)

// EngineName returns the canonical name of the active compiled VPN engine ("singbox" or "xray").
func EngineName() string {
	eng, err := engine.Default()
	if err != nil {
		return ""
	}
	return eng.Name()
}

// EngineCapabilities returns JSON-encoded engine.EngineCaps for the active engine.
func EngineCapabilities() ([]byte, error) {
	eng, err := engine.Default()
	if err != nil {
		return nil, err
	}
	return json.Marshal(eng.Caps())
}

// ComposeNeutralConfig validates a JSON-encoded engine.NeutralConfig and composes
// native configuration bytes using the active engine adapter.
func ComposeNeutralConfig(raw []byte) (string, error) {
	var cfg engine.NeutralConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return "", engine.ErrInvalidConfig
	}
	eng, err := engine.Default()
	if err != nil {
		return "", err
	}
	composed, err := eng.ComposeConfig(cfg)
	if err != nil {
		return "", err
	}
	return string(composed), nil
}

type fetchPlatformHooks struct {
	platform FetchPlatform
}

func (h fetchPlatformHooks) ProtectFD(fd int32) error {
	if h.platform == nil {
		return nil
	}
	return h.platform.ProtectNode(fd)
}

func (h fetchPlatformHooks) BindCurrentFD(int32) error { return nil }

func (h fetchPlatformHooks) SystemCertificatesPEM() string {
	if h.platform == nil {
		return ""
	}
	return h.platform.Certificates()
}

func (h fetchPlatformHooks) OnStageChanged(engine.ConnectStage) {}

// dialNode dials a protected proxy outbound through the active engine.Engine without TUN
// and without opening any localhost listening ports.
func dialNode(ctx context.Context, node profile.Endpoint, address string, platform FetchPlatform) (net.Conn, error) {
	spec, err := node.ToOutboundSpec()
	if err != nil {
		return nil, err
	}
	destinationIP, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" || !fetch.PublicIP(destinationIP) {
		return nil, fetch.ErrPolicy
	}
	eng, err := engine.Default()
	if err != nil {
		return nil, err
	}
	return eng.DialOutbound(ctx, spec, address, fetchPlatformHooks{platform: platform})
}
