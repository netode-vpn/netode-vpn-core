package fetch

import (
	"context"
	"encoding/json"
	"netode.local/netcore/common/profile"
	"time"
)

const MetadataPath = "/.well-known/netode/metadata-v1.json"
const RoutingMetadataPath = "/.well-known/netode/metadata-v2.json"
const ReleaseMetadataPath = "/.well-known/netode/metadata-release-v1.json"
const RecoveryReleaseMetadataPath = "/.well-known/netode/metadata-release-recovery-v1.json"

// RunMetadata sends only GET at one fixed public path: no bearer, password,
// cookie, device proof or account identifier, even with a historical locator.
func (c Client) RunMetadata(ctx context.Context) Result {
	return c.runMetadata(ctx, []string{MetadataPath})
}

// RunReleaseMetadata never falls back to the laboratory feeds.
func (c Client) RunReleaseMetadata(ctx context.Context) Result {
	return c.runMetadata(ctx, []string{ReleaseMetadataPath})
}

func (c Client) RunRecoveryReleaseMetadata(ctx context.Context) Result {
	return c.runMetadata(ctx, []string{RecoveryReleaseMetadataPath})
}

// RunRoutingMetadata uses the publication for clients that recognize the
// routing-preset role. Legacy fallback is for clients new to this feed.
func (c Client) RunRoutingMetadata(ctx context.Context, allowLegacy bool) Result {
	paths := []string{RoutingMetadataPath}
	if allowLegacy {
		paths = append(paths, MetadataPath)
	}
	return c.runMetadata(ctx, paths)
}

func (c Client) runMetadata(ctx context.Context, paths []string) Result {
	r := Result{Code: "FETCH_POLICY_REJECTED", Attempts: []Attempt{}}
	if c.MobileRealm != "production" || c.DirectDial == nil || c.Roots == nil || c.Validate == nil || len(c.Nodes) > 3 || len(c.Edges) < 1 || len(c.Edges) > 8 || len(c.Nodes) > 0 && c.Dial == nil {
		return r
	}
	for _, edge := range c.Edges {
		if edge.Validate() != nil {
			return r
		}
	}
	for _, node := range c.Nodes {
		if _, err := node.Compose(); err != nil {
			return r
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r.Code = "FETCH_UNAVAILABLE"
	nodes := append([]profile.Endpoint{{}}, c.Nodes...)
	count := 0
	for _, node := range nodes {
		for i := 0; i < 4; i++ {
			for _, edge := range c.Edges {
				if i >= len(edge.Addresses) {
					continue
				}
				for _, path := range paths {
					if count >= 12 {
						return r
					}
					count++
					if ctx.Err() != nil {
						r.Code = contextCode(ctx)
						return r
					}
					attempt, stop := context.WithTimeout(ctx, 4*time.Second)
					diagnostic := &TransferDiagnostic{}
					body, status, retry, code := c.attemptTracked(attempt, Params{Operation: "metadata"}, path, node, edge, edge.Addresses[i], diagnostic)
					stop()
					if code == "OK" && (!metadataMatchesPath(body, path) || c.Validate(body, node) != nil) {
						clear(body)
						body = nil
						code = "FETCH_RESPONSE_REJECTED"
						diagnostic.Stage = "SIGNED_RESPONSE"
					}
					if ctx.Err() != nil {
						clear(body)
						r.Code = contextCode(ctx)
						return r
					}
					r.Attempts = append(r.Attempts, Attempt{NodeID: node.ID, EdgeID: edge.ID, Code: code, Diagnostic: diagnostic})
					if code == "OK" {
						r.Code = code
						r.Body = body
						r.HTTPStatus = status
						r.NodeID = node.ID
						r.EdgeID = edge.ID
						return r
					}
					clear(body)
					// No account credentials were sent: a broken mirror's 401/403 is
					// not an account decision and must not suppress the other mirrors.
					if status == 429 {
						r.Code = code
						r.HTTPStatus = status
						r.RetryAfter = retry
						return r
					}
				}
			}
		}
	}
	return r
}

func metadataMatchesPath(body []byte, path string) bool {
	var bundle struct {
		RoutingPreset json.RawMessage `json:"routing_preset"`
	}
	if json.Unmarshal(body, &bundle) != nil {
		return false
	}
	switch path {
	case MetadataPath:
		return len(bundle.RoutingPreset) == 0
	case ReleaseMetadataPath, RecoveryReleaseMetadataPath:
		return len(bundle.RoutingPreset) == 0 || bundle.RoutingPreset[0] == '{'
	default:
		return len(bundle.RoutingPreset) > 0 && bundle.RoutingPreset[0] == '{'
	}
}
