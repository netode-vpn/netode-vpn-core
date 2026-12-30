package fetch

import (
	"context"
	"net/http/httptrace"
	"netode.local/netcore/common/profile"
	"time"
)

const ProbePath = "/.well-known/netode/connectivity-v1.bin"
const ProbeSize = 131072

func ValidProbeBody(body []byte) bool {
	if len(body) != ProbeSize {
		return false
	}
	for i, b := range body {
		if b != byte(i%251) {
			return false
		}
	}
	return true
}

type ProbeResult struct {
	EndpointID         string    `json:"endpoint_id"`
	Code               string    `json:"code"`
	Milliseconds       int64     `json:"milliseconds"`
	BytesPerSecond     int64     `json:"bytes_per_second"`
	Attempts           []Attempt `json:"attempts,omitempty"`
	ComparisonCode     string    `json:"comparison_code,omitempty"`
	ComparisonAttempts []Attempt `json:"comparison_attempts,omitempty"`
}

// Diagnostic only: consume one unused attempt, on the same node and first origin/IP.
// The caller supplies the fresh-node Dial; a successful comparison MUST NOT replace
// the original failed TUN result or make the endpoint eligible for automatic selection.
func (c Client) CompareFailedCurrent(ctx context.Context, current string, prior ProbeResult) ProbeResult {
	if ctx.Err() != nil || current == "" || prior.EndpointID != current || prior.Code != "UNAVAILABLE" ||
		len(prior.Attempts) != 1 || len(prior.ComparisonAttempts) != 0 || prior.ComparisonCode != "" ||
		len(c.Nodes) < 1 || len(c.Nodes) > 10 || len(c.Edges) < 1 || len(c.Edges) > 8 ||
		prior.Attempts[0].NodeID != current || prior.Attempts[0].EdgeID != c.Edges[0].ID ||
		c.Edges[0].Validate() != nil {
		return prior
	}
	for _, node := range c.Nodes {
		if node.ID != current {
			continue
		}
		c.Nodes = []profile.Endpoint{node}
		edge := c.Edges[0]
		edge.Addresses = edge.Addresses[:1]
		c.Edges = []Edge{edge}
		compared := c.ProbeServers(ctx, false, false)
		if len(compared) == 1 && ctx.Err() == nil {
			prior.ComparisonCode = compared[0].Code
			prior.ComparisonAttempts = compared[0].Attempts
		}
		break
	}
	return prior
}

// Fixed public target over the real node protocol; no direct TCP node scan or credentials to HTTP.
// The full 128 KiB must arrive before a host is usable. A good handshake alone is insufficient.
func (c Client) ProbeServers(ctx context.Context, connect, preferFirst bool) []ProbeResult {
	result := []ProbeResult{}
	if len(c.Nodes) < 1 || len(c.Nodes) > 10 || len(c.Edges) < 1 || len(c.Edges) > 8 || c.Dial == nil || c.Roots == nil {
		return result
	}
	for _, edge := range c.Edges {
		if edge.Validate() != nil {
			return result
		}
	}
	budget := 45 * time.Second
	if connect {
		budget = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for _, node := range c.Nodes {
		item := ProbeResult{EndpointID: node.ID, Code: "UNAVAILABLE"}
		if _, e := node.Compose(); e != nil {
			return []ProbeResult{}
		}
		if ctx.Err() != nil {
			break
		}
		// At most two independent delivery origins/addresses per endpoint.
		attempts := 0
		for addressIndex := 0; addressIndex < 4; addressIndex++ {
			for _, edge := range c.Edges {
				if addressIndex >= len(edge.Addresses) {
					continue
				}
				ip := edge.Addresses[addressIndex]
				if attempts >= 2 || ctx.Err() != nil {
					break
				}
				attempts++
				started := time.Now()
				var wroteRequest time.Time
				var firstByteFromWrite int64
				var firstByteTotal int64
				attempt, stop := context.WithTimeout(ctx, 4*time.Second)
				attempt = httptrace.WithClientTrace(attempt, &httptrace.ClientTrace{
					WroteRequest: func(httptrace.WroteRequestInfo) {
						if wroteRequest.IsZero() {
							wroteRequest = time.Now()
						}
					},
					GotFirstResponseByte: func() {
						now := time.Now()
						firstByteTotal = now.Sub(started).Milliseconds()
						if !wroteRequest.IsZero() {
							firstByteFromWrite = now.Sub(wroteRequest).Milliseconds()
						}
					},
				})
				diagnostic := &TransferDiagnostic{}
				body, status, _, code := c.attemptTracked(attempt, Params{Operation: "server_probe"}, ProbePath, node, edge, ip, diagnostic)
				stop()
				valid := code == "OK" && status == 200 && ValidProbeBody(body)
				if code == "OK" && !valid {
					code = "FETCH_RESPONSE_REJECTED"
					diagnostic.Stage = "PROBE_CONTENT"
				}
				item.Attempts = append(item.Attempts, Attempt{NodeID: node.ID, EdgeID: edge.ID, Code: code, Diagnostic: diagnostic})
				clear(body)
				if valid {
					item.Code = "OK"
					rttMs := firstByteFromWrite
					if rttMs <= 0 {
						rttMs = firstByteTotal
					}
					item.Milliseconds = max(1, rttMs)
					item.BytesPerSecond = ProbeSize * 1000 / max(1, time.Since(started).Milliseconds())
					break
				}
				if status == 429 {
					item.Code = "RATE_LIMITED"
					break
				}
			}
			if item.Code != "UNAVAILABLE" {
				break
			}
		}
		if ctx.Err() == context.Canceled {
			break
		}
		result = append(result, item)
		if item.Code == "RATE_LIMITED" {
			break
		}
		if preferFirst && len(result) == 1 && item.Code == "OK" {
			break
		}
	}
	return result
}
