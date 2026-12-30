package netapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/routing"
	"netode.local/netcore/common/subscription"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/engine"
)

// TunnelPlatform is the gomobile-safe callback bridge implemented by Android/iOS
// VPN service code to protect sockets and receive cascade stage notifications.
type TunnelPlatform interface {
	ProtectFD(fd int32) error
	BindCurrentFD(fd int32) error
	ResolveHost(host string) (string, error)
	SystemCertificatesPEM() string
	OnStageChanged(stage string)
}

type tunnelPlatformHooks struct {
	platform TunnelPlatform
}

func (h tunnelPlatformHooks) ProtectFD(fd int32) error {
	if h.platform == nil {
		return nil
	}
	return h.platform.ProtectFD(fd)
}

func (h tunnelPlatformHooks) BindCurrentFD(fd int32) error {
	if h.platform == nil {
		return nil
	}
	return h.platform.BindCurrentFD(fd)
}

func (h tunnelPlatformHooks) ResolveHost(host string) ([]string, error) {
	if h.platform == nil {
		return nil, errors.New("physical host resolver unavailable")
	}
	raw, err := h.platform.ResolveHost(host)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty physical host resolution result")
	}
	return out, nil
}

func (h tunnelPlatformHooks) SystemCertificatesPEM() string {
	if h.platform == nil {
		return ""
	}
	return h.platform.SystemCertificatesPEM()
}

func (h tunnelPlatformHooks) OnStageChanged(stage engine.ConnectStage) {
	if h.platform == nil {
		return
	}
	h.platform.OnStageChanged(string(stage))
}

var (
	engineTunnelMu     sync.Mutex
	activeEngineTunnel engine.Engine
)

// StartEngineTunnel starts the active compiled VPN engine (singbox or xray) directly
// on tunFD using a validated NeutralConfig JSON payload, cleanly stopping any prior
// active engine instance first.
func StartEngineTunnel(tunFD int32, mtu int32, tunAddress string, neutralConfigJSON []byte, platform TunnelPlatform) error {
	if tunFD < 0 {
		return engine.ErrInvalidTunDevice
	}
	var cfg engine.NeutralConfig
	if err := json.Unmarshal(neutralConfigJSON, &cfg); err != nil {
		return engine.ErrInvalidConfig
	}
	if mtu > 0 {
		cfg.MTU = int(mtu)
	}
	if tunAddress != "" {
		cfg.TunAddress = tunAddress
	}
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return err
	}

	engineTunnelMu.Lock()
	defer engineTunnelMu.Unlock()

	if activeEngineTunnel != nil {
		_ = activeEngineTunnel.Stop()
		activeEngineTunnel = nil
	}

	eng, err := engine.Default()
	if err != nil {
		return err
	}
	tunDev := engine.TunDevice{
		FD:           int(tunFD),
		MTU:          cfg.MTU,
		Inet4Address: cfg.TunAddress,
	}
	var hooks engine.PlatformHooks
	if platform != nil {
		hooks = tunnelPlatformHooks{platform: platform}
	}
	if err := eng.Start(context.Background(), tunDev, cfg, hooks); err != nil {
		_ = eng.Stop()
		return err
	}
	activeEngineTunnel = eng
	return nil
}

// StopEngineTunnel stops the active engine tunnel if running. Safe to call repeatedly.
func StopEngineTunnel() error {
	engineTunnelMu.Lock()
	eng := activeEngineTunnel
	activeEngineTunnel = nil
	engineTunnelMu.Unlock()

	if eng != nil {
		return eng.Stop()
	}
	return nil
}

// EngineTunnelStats returns JSON-encoded engine.Stats for the active engine tunnel,
// or zeroed Stats with the active engine name when stopped.
func EngineTunnelStats() ([]byte, error) {
	engineTunnelMu.Lock()
	eng := activeEngineTunnel
	engineTunnelMu.Unlock()

	if eng != nil {
		return json.Marshal(eng.Stats())
	}
	return json.Marshal(engine.Stats{
		EngineName: EngineName(),
	})
}

// CheckNeutralConfig validates neutralConfigJSON and verifies that the active engine
// adapter can compose a valid native configuration from it.
func CheckNeutralConfig(neutralConfigJSON []byte) error {
	var cfg engine.NeutralConfig
	if err := json.Unmarshal(neutralConfigJSON, &cfg); err != nil {
		return engine.ErrInvalidConfig
	}
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return err
	}
	eng, err := engine.Default()
	if err != nil {
		return err
	}
	_, err = eng.ComposeConfig(cfg)
	return err
}

// ComposeClassicNeutralConfig builds a validated JSON-encoded engine.NeutralConfig
// for the classic subscription server at index, applying MTU, LAN, strict mode,
// RU direct preset, and optional custom destination rules.
func ComposeClassicNeutralConfig(raw []byte, index int32, mtu int32, allowLAN bool, strictMode bool, customRulesJSON []byte, ruDirect bool) ([]byte, error) {
	return ComposeClassicNeutralConfigV2(raw, index, mtu, allowLAN, strictMode, customRulesJSON, ruDirect, false, 0)
}

// ComposeClassicNeutralConfigV2 extends ComposeClassicNeutralConfig with opt-in LAN proxy settings.
func ComposeClassicNeutralConfigV2(raw []byte, index int32, mtu int32, allowLAN bool, strictMode bool, customRulesJSON []byte, ruDirect bool, lanProxyEnabled bool, lanProxyPort int32) ([]byte, error) {
	cfg, err := subscription.ImportNeutralConfig(raw, int(index), "")
	if err != nil {
		return nil, err
	}
	if err := applyNeutralOptions(&cfg, mtu, allowLAN, strictMode, customRulesJSON, ruDirect, lanProxyEnabled, lanProxyPort); err != nil {
		return nil, err
	}
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return nil, err
	}
	return json.Marshal(cfg)
}

// ComposeProfileNeutralConfig decodes and verifies the signed Netode profile bundle
// (v1/v2/v3) from encrypted state, selects endpointID (or the best engine-compatible
// cascade candidate when endpointID is empty), and returns JSON-encoded engine.NeutralConfig.
func ComposeProfileNeutralConfig(state, pinnedRoot, sessionScope, clock []byte, endpointID string, mtu int32, allowLAN bool, strictMode bool, customRulesJSON []byte, ruDirect bool) ([]byte, error) {
	return ComposeProfileNeutralConfigV2(state, pinnedRoot, sessionScope, clock, endpointID, mtu, allowLAN, strictMode, customRulesJSON, ruDirect, false, 0)
}

// ComposeProfileNeutralConfigV2 extends ComposeProfileNeutralConfig with opt-in LAN proxy settings.
func ComposeProfileNeutralConfigV2(state, pinnedRoot, sessionScope, clock []byte, endpointID string, mtu int32, allowLAN bool, strictMode bool, customRulesJSON []byte, ruDirect bool, lanProxyEnabled bool, lanProxyPort int32) ([]byte, error) {
	root, err := trust.DecodeRoot(pinnedRoot)
	if err != nil {
		return nil, errors.New("TRUST_UNCONFIGURED")
	}
	var scope envelope.Scope
	var sample cache.Sample
	if envelope.DecodeStrict(sessionScope, &scope) != nil || envelope.DecodeStrict(clock, &sample) != nil {
		return nil, errors.New("INVALID_CONTEXT")
	}
	bundle, expert, recoveryID, err := cache.CachedProfile(state, root, scope, sample)
	if err != nil {
		return nil, errors.New(cache.Code(err))
	}

	eng, err := engine.Default()
	if err != nil {
		return nil, err
	}
	caps := eng.Caps()

	var chosen *profile.Endpoint
	if endpointID != "" {
		for i := range bundle.Endpoints {
			if bundle.Endpoints[i].ID == endpointID {
				chosen = &bundle.Endpoints[i]
				break
			}
		}
		if chosen == nil {
			return nil, profile.ErrBundle
		}
		if !caps.SupportsProtocol(chosen.CanonicalProtocol()) {
			return nil, engine.ErrUnsupportedProtocol
		}
	} else {
		hostID := ""
		if recoveryID != "" {
			for _, ep := range bundle.Endpoints {
				if ep.ID == recoveryID {
					hostID = ep.HostInfo().ID
					break
				}
			}
		}
		opts := profile.CascadeOptions{
			Bundle:     bundle,
			HostID:     hostID,
			EngineCaps: caps,
		}
		if expert != nil {
			opts.PreferTCPOnMobile = expert.PreferTCPMobile
			opts.PinnedHostID = expert.PinnedHostID
			opts.PinnedProtocol = engine.ProtocolKind(expert.PinnedProtocol)
		}
		candidates, candErr := profile.OrderedCandidates(opts)
		if candErr != nil {
			return nil, candErr
		}
		chosen = &candidates[0]
	}

	routingCfg := engine.RoutingConfig{RejectIPv6: true}
	cfg, err := chosen.ToNeutralConfig(chosen.ID, routing.RandomTunAddress(nil), routingCfg, engine.DefaultMTU, allowLAN, strictMode)
	if err != nil {
		return nil, err
	}
	if err := applyNeutralOptions(&cfg, mtu, allowLAN, strictMode, customRulesJSON, ruDirect, lanProxyEnabled, lanProxyPort); err != nil {
		return nil, err
	}
	if err := engine.ValidateNeutralConfig(cfg); err != nil {
		return nil, err
	}
	return json.Marshal(cfg)
}

// ClassicBatchCooldownSeconds returns remaining seconds before another classic batch
// URL-test may run on networkSig (gomobile-safe int32 wrapper).
func ClassicBatchCooldownSeconds(networkSig string) int32 {
	return int32(CheckClassicBatchCooldown(networkSig, time.Now()))
}

func applyNeutralOptions(cfg *engine.NeutralConfig, mtu int32, allowLAN bool, strictMode bool, customRulesJSON []byte, ruDirect bool, lanProxyEnabled bool, lanProxyPort int32) error {
	if mtu > 0 {
		cfg.MTU = int(mtu)
	} else if cfg.MTU == 0 {
		cfg.MTU = engine.DefaultMTU
	}
	cfg.StrictMode = strictMode
	cfg.AllowLAN = allowLAN && !strictMode
	if lanProxyEnabled {
		cfg.LanProxy = &engine.LanProxySpec{
			Enabled: true,
			Port:    int(lanProxyPort),
		}
	} else {
		cfg.LanProxy = nil
	}
	cfg.Routing.RejectIPv6 = true
	if strictMode || !ruDirect {
		cfg.Routing.RussianDirectEnabled = false
		cfg.Routing.DirectDomainSuffixes = nil
	} else {
		cfg.Routing.RussianDirectEnabled = true
		cfg.Routing.DirectDomainSuffixes = routing.EmbeddedRussianDirectSuffixes()
	}
	if len(customRulesJSON) > 0 {
		parsed, err := parseCustomDestinationRules(customRulesJSON, strictMode)
		if err != nil {
			return err
		}
		cfg.Routing.CustomRules = parsed
	}
	return nil
}

func parseCustomDestinationRules(raw []byte, strictMode bool) ([]engine.DestinationRule, error) {
	if len(raw) > 96<<10 {
		return nil, routing.ErrInvalidDestinationRule
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "[]" {
		return nil, nil
	}
	// Accept either common/routing.DestinationRule ({kind, value, action}) or
	// engine.DestinationRule ({match_type, value, action}).
	var routeRules []routing.DestinationRule
	if envelope.DecodeStrict(raw, &routeRules) == nil && routeRules != nil {
		if len(routeRules) > 256 {
			return nil, routing.ErrInvalidDestinationRule
		}
		out := make([]engine.DestinationRule, 0, len(routeRules))
		for _, r := range routeRules {
			preview, err := routing.PreviewDestination(r, nil, strictMode)
			if err != nil {
				return nil, err
			}
			action := "proxy"
			if preview.Rule.Action == routing.Direct {
				if strictMode {
					continue
				}
				action = "direct"
			}
			matchType := "domain"
			switch preview.Rule.Kind {
			case routing.Domain:
				matchType = "domain"
			case routing.Suffix:
				matchType = "domain_suffix"
			case routing.IP:
				matchType = "ip_cidr"
			}
			out = append(out, engine.DestinationRule{
				MatchType: matchType,
				Value:     preview.Rule.Value,
				Action:    action,
			})
		}
		return out, nil
	}

	var engineRules []engine.DestinationRule
	if envelope.DecodeStrict(raw, &engineRules) == nil && engineRules != nil {
		if len(engineRules) > 256 {
			return nil, routing.ErrInvalidDestinationRule
		}
		out := make([]engine.DestinationRule, 0, len(engineRules))
		for _, r := range engineRules {
			var kind routing.Kind
			switch r.MatchType {
			case "domain":
				kind = routing.Domain
			case "domain_suffix":
				kind = routing.Suffix
			case "ip_cidr":
				kind = routing.IP
			default:
				return nil, routing.ErrInvalidDestinationRule
			}
			var act routing.Action
			switch r.Action {
			case "proxy":
				act = routing.VPN
			case "direct":
				act = routing.Direct
			default:
				return nil, routing.ErrInvalidDestinationRule
			}
			preview, err := routing.PreviewDestination(routing.DestinationRule{Kind: kind, Value: r.Value, Action: act}, nil, strictMode)
			if err != nil {
				return nil, err
			}
			if act == routing.Direct && strictMode {
				continue
			}
			out = append(out, engine.DestinationRule{
				MatchType: r.MatchType,
				Value:     preview.Rule.Value,
				Action:    r.Action,
			})
		}
		return out, nil
	}

	return nil, routing.ErrInvalidDestinationRule
}
