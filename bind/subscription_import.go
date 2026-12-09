//go:build engine_singbox

package netapi

import (
	"context"
	"encoding/json"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/subscription"
	"netode.local/netcore/common/trust"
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
	if platform == nil {
		return nil, fetch.ErrPolicy
	}
	file, err := fetch.DownloadSubscription(context.Background(), source, allowHTTP, platform.ProtectNode)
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
	names := make([]string, 0, len(parsed.Endpoints))
	outbounds := make([]map[string]any, 0, len(parsed.Endpoints))
	for _, endpoint := range parsed.Endpoints {
		names = append(names, endpoint.Name)
		endpoint.Outbound["tag"] = endpoint.Name
		outbounds = append(outbounds, endpoint.Outbound)
	}
	body, err := json.Marshal(map[string]any{"outbounds": outbounds})
	if err != nil {
		return nil, err
	}
	defer clear(body)
	return json.Marshal(map[string]any{"names": names, "skipped": parsed.Skipped, "body": body})
}

func ComposeClassicSubscription(raw []byte, index int) (string, error) {
	return subscription.ComposeImport(raw, index)
}
