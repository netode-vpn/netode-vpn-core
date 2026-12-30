package netapi

import (
	"encoding/json"
	"strings"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/routing"
	"netode.local/netcore/common/trust"
)

// PreviewDestinationRule exposes the device-local rule preview to Android.
// It has no side effects and receives no profile or account data.
func PreviewDestinationRule(raw []byte, strict bool) ([]byte, error) {
	const maxPreviewBytes = 512 << 10
	const maxExisting = 256
	var request struct {
		Candidate json.RawMessage   `json:"candidate"`
		Existing  []json.RawMessage `json:"existing"`
	}
	if len(raw) > maxPreviewBytes || envelope.ExactMembers(raw, "candidate", "existing") != nil ||
		envelope.DecodeStrict(raw, &request) != nil || len(request.Existing) > maxExisting {
		return nil, routing.ErrInvalidDestinationRule
	}
	decodeRule := func(raw json.RawMessage, dst *routing.DestinationRule) bool {
		return envelope.ExactMembers(raw, "kind", "value", "action") == nil && json.Unmarshal(raw, dst) == nil
	}
	var candidate routing.DestinationRule
	if !decodeRule(request.Candidate, &candidate) {
		return nil, routing.ErrInvalidDestinationRule
	}
	existing := make([]routing.DestinationRule, len(request.Existing))
	for i, item := range request.Existing {
		if !decodeRule(item, &existing[i]) {
			return nil, routing.ErrInvalidDestinationRule
		}
	}
	preview, err := routing.PreviewDestination(candidate, existing, strict)
	if err != nil {
		return nil, err
	}
	return json.Marshal(preview)
}

// ApplyDestinationRules accepts the private Android store snapshot and the
// trusted configuration assembled by the engine. It never modifies a profile.
func ApplyDestinationRules(config string, raw []byte, strict bool) (string, error) {
	return ApplyDestinationRulesWithPreset(config, raw, strict, nil)
}

func ApplyDestinationRulesWithPreset(config string, raw []byte, strict bool, presetRaw []byte) (string, error) {
	return applyDestinationRules(config, raw, strict, presetRaw, false, nil)
}

// ApplyTunnelDNS configures protected client DNS together with the selected rules.
func ApplyTunnelDNS(config string, raw []byte, strict bool, presetRaw []byte) (string, error) {
	return applyDestinationRules(config, raw, strict, presetRaw, true, nil)
}

// ApplyTunnelNetwork allows only the on-link prefixes supplied by the device.
func ApplyTunnelNetwork(config string, raw []byte, strict bool, presetRaw []byte, lanCIDRs string) (string, error) {
	return ApplyTunnelNetworkV2(config, raw, strict, presetRaw, lanCIDRs, false)
}

// ApplyTunnelNetworkV2 applies custom rules, optional signed cloud preset (or built-in
// Russian direct domain suffixes when russianDirect is true and no signed preset is set),
// and optional LAN CIDRs.
func ApplyTunnelNetworkV2(config string, raw []byte, strict bool, presetRaw []byte, lanCIDRs string, russianDirect bool) (string, error) {
	return ApplyTunnelNetworkV3(config, raw, strict, presetRaw, lanCIDRs, russianDirect, false, 0)
}

// ApplyTunnelNetworkV3 extends ApplyTunnelNetworkV2 with an opt-in LAN mixed proxy inbound.
func ApplyTunnelNetworkV3(config string, raw []byte, strict bool, presetRaw []byte, lanCIDRs string, russianDirect bool, lanProxyEnabled bool, lanProxyPort int32) (string, error) {
	if len(lanCIDRs) > 4096 {
		return "", routing.ErrTunnelRouting
	}
	var prefixes []string
	if lanCIDRs != "" {
		prefixes = strings.Split(lanCIDRs, ",")
	}
	lanProxy := routing.LanProxyOptions{
		Enabled: lanProxyEnabled,
		Port:    int(lanProxyPort),
	}
	return applyDestinationRulesWithRu(config, raw, strict, presetRaw, true, prefixes, russianDirect, lanProxy)
}

func applyDestinationRules(config string, raw []byte, strict bool, presetRaw []byte, interceptDNS bool, lan []string) (string, error) {
	return applyDestinationRulesWithRu(config, raw, strict, presetRaw, interceptDNS, lan, false, routing.LanProxyOptions{})
}

func applyDestinationRulesWithRu(config string, raw []byte, strict bool, presetRaw []byte, interceptDNS bool, lan []string, russianDirect bool, lanProxy routing.LanProxyOptions) (string, error) {
	var rules []routing.DestinationRule
	if len(raw) > 96<<10 || envelope.DecodeStrict(raw, &rules) != nil || rules == nil {
		return "", routing.ErrInvalidDestinationRule
	}
	var preset routing.CloudPreset
	if !strict && len(presetRaw) != 0 {
		var err error
		preset, err = routing.DecodeCloudPreset(presetRaw)
		if err != nil {
			return "", err
		}
	} else if !strict && russianDirect {
		suffixes := routing.EmbeddedRussianDirectSuffixes()
		preset.Rules = make([]routing.PresetRule, 0, len(suffixes))
		for _, s := range suffixes {
			preset.Rules = append(preset.Rules, routing.PresetRule{
				Kind:  routing.Suffix,
				Value: s,
			})
		}
	}
	if interceptDNS {
		return routing.ApplyTunnelNetworkWithLanProxy(config, rules, strict, preset, lan, lanProxy)
	}
	return routing.ApplyDestinationRulesWithPreset(config, rules, strict, preset)
}

// SelectedRoutingPreset exposes an authenticated snapshot to the VPN service.
func SelectedRoutingPreset(state, pinnedRoot, clock []byte) ([]byte, error) {
	pin, err := trust.DecodeRoot(pinnedRoot)
	if err != nil {
		return nil, err
	}
	var sample cache.Sample
	if envelope.DecodeStrict(clock, &sample) != nil {
		return nil, cache.ErrRequest
	}
	return cache.SelectedRoutingPreset(state, pin, sample)
}
