package netapi

import (
	"context"
	"encoding/json"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/subscription"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/engine"
)

func IsNetodeSubscription(state, pinnedRoot, clock []byte, source string) (bool, error) {
	root, err := trust.DecodeRoot(pinnedRoot)
	if err != nil {
		return false, err
	}
	var sample cache.Sample
	if envelope.DecodeStrict(clock, &sample) != nil {
		return false, cache.ErrRequest
	}
	return cache.IsNetodeSubscription(state, root, sample, source)
}

func DownloadClassicSubscription(source string, allowHTTP bool, platform FetchPlatform) ([]byte, error) {
	return DownloadClassicSubscriptionRouted(source, allowHTTP, false, platform)
}

func DownloadClassicSubscriptionRouted(source string, allowHTTP bool, viaTunnel bool, platform FetchPlatform) ([]byte, error) {
	if platform == nil {
		return nil, fetch.ErrPolicy
	}
	file, err := fetch.DownloadSubscriptionWithOptions(context.Background(), source, allowHTTP, platform.ProtectNode, viaTunnel)
	if err != nil {
		return nil, err
	}
	defer clear(file.Body)
	return json.Marshal(map[string]any{"body": file.Body, "title": file.Title, "interval": file.UpdateInterval, "usage": file.UserInfo})
}

func ClassicSubscriptionSummary(raw []byte) ([]byte, error) {
	parsed, err := subscription.ParseImport(raw)
	if err != nil {
		return nil, err
	}
	eng, _ := engine.Default()
	var caps engine.EngineCaps
	if eng != nil {
		caps = eng.Caps()
	}

	names := make([]string, 0, len(parsed.Endpoints))
	outbounds := make([]map[string]any, 0, len(parsed.Endpoints))
	servers := make([]map[string]any, 0, len(parsed.Endpoints))
	for i, endpoint := range parsed.Endpoints {
		names = append(names, endpoint.Name)
		endpoint.Outbound["tag"] = endpoint.Name
		outbounds = append(outbounds, endpoint.Outbound)

		supported := true
		unsupportedReason := ""
		if eng != nil && !caps.SupportsProtocol(endpoint.Spec.Protocol) {
			supported = false
			unsupportedReason = "protocol_unsupported_by_" + caps.Name
		}
		servers = append(servers, map[string]any{
			"index":              i,
			"name":               endpoint.Name,
			"country":            endpoint.Country,
			"flag_cc":            endpoint.FlagCC,
			"protocol":           endpoint.Protocol,
			"transport":          endpoint.Transport,
			"tls_mode":           endpoint.TLSMode,
			"quality":            "none",
			"last_rtt_ms":        nil,
			"last_checked_at":    nil,
			"last_connected_at":  nil,
			"unstable":           false,
			"favorite":           false,
			"supported":          supported,
			"unsupported_reason": unsupportedReason,
		})
	}
	body, err := json.Marshal(map[string]any{"outbounds": outbounds})
	if err != nil {
		return nil, err
	}
	defer clear(body)
	return json.Marshal(map[string]any{
		"names":           names,
		"server_count":    len(parsed.Endpoints),
		"skipped":         parsed.Skipped,
		"skipped_count":   parsed.Skipped,
		"skipped_reasons": parsed.SkippedReasons,
		"truncated":       parsed.Truncated,
		"source_kind":     parsed.SourceKind,
		"servers":         servers,
		"body":            body,
	})
}

func ComposeClassicSubscription(raw []byte, index int) (string, error) {
	return subscription.ComposeImport(raw, index)
}
