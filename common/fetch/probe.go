package fetch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"netode.local/netcore/common/profile"
	"sync"
	"sync/atomic"
	"time"
)

const ProbePath = "/.well-known/netode/connectivity-v1.bin"
const ProbeSize = 131072
const ProbeLightSize = 4096

func ValidProbeBody(body []byte) bool {
	return ValidProbePrefix(body, ProbeSize)
}

func ValidProbePrefix(body []byte, expectedLen int) bool {
	if expectedLen <= 0 || expectedLen > ProbeSize || len(body) != expectedLen {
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
// Connect probes require the full 128 KiB payload to verify sustained transfer before switching.
// Pre-connect server list probes request a 4 KiB Range slice (with full 200 OK fallback) and run
// with bounded concurrency so cold starts over slow mobile networks complete quickly.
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
	for _, node := range c.Nodes {
		if _, e := node.Compose(); e != nil {
			return []ProbeResult{}
		}
	}
	budget := 25 * time.Second
	if connect {
		budget = 20 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	// Sequential short-circuiting when preferFirst is requested (last-mode or per-host fallback)
	// or when there is only one candidate.
	if preferFirst || len(c.Nodes) == 1 {
		for _, node := range c.Nodes {
			if probeCtx.Err() != nil {
				break
			}
			item := c.probeOne(probeCtx, node, !connect)
			if probeCtx.Err() == context.Canceled || ctx.Err() == context.Canceled {
				break
			}
			result = append(result, item)
			if item.Code == "RATE_LIMITED" {
				break
			}
			if preferFirst && item.Code == "OK" {
				break
			}
		}
		return result
	}

	// Bounded parallel probing for multi-node checks (at most 3 concurrent cold outbounds).
	workerCtx, stopWorkers := context.WithCancel(probeCtx)
	defer stopWorkers()

	const maxConcurrency = 3
	workers := min(maxConcurrency, len(c.Nodes))
	slots := make([]ProbeResult, len(c.Nodes))
	filled := make([]bool, len(c.Nodes))
	jobs := make(chan int, len(c.Nodes))
	for i := range c.Nodes {
		jobs <- i
	}
	close(jobs)

	var rateLimited atomic.Bool
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if workerCtx.Err() != nil || rateLimited.Load() {
					return
				}
				item := c.probeOne(workerCtx, c.Nodes[idx], !connect)
				if ctx.Err() == context.Canceled {
					return
				}
				// Ignore results aborted purely because a sibling hit 429 RATE_LIMITED.
				if rateLimited.Load() && item.Code != "RATE_LIMITED" {
					return
				}
				slots[idx] = item
				filled[idx] = true
				if item.Code == "RATE_LIMITED" {
					rateLimited.Store(true)
					stopWorkers()
					return
				}
			}
		}()
	}
	wg.Wait()

	if ctx.Err() == context.Canceled {
		return []ProbeResult{}
	}
	for i := range slots {
		if filled[i] {
			result = append(result, slots[i])
		}
	}
	return result
}

func (c Client) probeOne(ctx context.Context, node profile.Endpoint, lightweight bool) ProbeResult {
	item := ProbeResult{EndpointID: node.ID, Code: "UNAVAILABLE"}
	rangeHeader := ""
	if lightweight {
		rangeHeader = fmt.Sprintf("bytes=0-%d", ProbeLightSize-1)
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
			attempt, stop := context.WithTimeout(ctx, 7*time.Second)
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
			body, status, _, code := c.attemptWithRange(attempt, Params{Operation: "server_probe"}, ProbePath, node, edge, ip, diagnostic, rangeHeader)
			stop()
			valid := false
			if code == "OK" {
				if lightweight && status == http.StatusPartialContent {
					valid = ValidProbePrefix(body, ProbeLightSize)
				} else if status == http.StatusOK {
					valid = ValidProbeBody(body)
				}
			}
			if code == "OK" && !valid {
				code = "FETCH_RESPONSE_REJECTED"
				diagnostic.Stage = "PROBE_CONTENT"
			}
			bodyLen := int64(len(body))
			item.Attempts = append(item.Attempts, Attempt{NodeID: node.ID, EdgeID: edge.ID, Code: code, Diagnostic: diagnostic})
			clear(body)
			if valid {
				item.Code = "OK"
				rttMs := firstByteFromWrite
				if rttMs <= 0 {
					rttMs = firstByteTotal
				}
				item.Milliseconds = max(1, rttMs)
				item.BytesPerSecond = bodyLen * 1000 / max(1, time.Since(started).Milliseconds())
				break
			}
			if status == http.StatusTooManyRequests {
				item.Code = "RATE_LIMITED"
				break
			}
		}
		if item.Code != "UNAVAILABLE" {
			break
		}
	}
	return item
}
