package profile

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"netode.local/netcore/engine"
)

var (
	ErrNoCascadeCandidates       = errors.New("no compatible endpoints available for protocol cascade")
	ErrPinnedProtocolUnavailable = errors.New("pinned protocol is unavailable for selected host")
	ErrCascadeExhausted          = errors.New("all protocol cascade candidates failed")
)

type NetworkKind string

const (
	NetworkUnknown NetworkKind = "unknown"
	NetworkWiFi    NetworkKind = "wifi"
	NetworkMobile  NetworkKind = "mobile"
)

// CascadeMemory remembers the last working protocol per opaque network signature
// (e.g. hashed network type/carrier/SSID) in memory without storing PII.
type CascadeMemory struct {
	mu      sync.RWMutex
	byNet   map[string]engine.ProtocolKind
	maxKeys int
}

func NewCascadeMemory() *CascadeMemory {
	return &CascadeMemory{
		byNet:   make(map[string]engine.ProtocolKind),
		maxKeys: 64,
	}
}

func (m *CascadeMemory) LastProtocol(networkSig string) (engine.ProtocolKind, bool) {
	if m == nil || networkSig == "" {
		return "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.byNet[networkSig]
	return p, ok
}

func (m *CascadeMemory) Remember(networkSig string, proto engine.ProtocolKind) {
	if m == nil || networkSig == "" || proto == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byNet == nil {
		m.byNet = make(map[string]engine.ProtocolKind)
	}
	if len(m.byNet) >= m.maxKeys {
		// Evict one arbitrary key to keep memory bounded.
		for k := range m.byNet {
			delete(m.byNet, k)
			break
		}
	}
	m.byNet[networkSig] = proto
}

type CascadeOptions struct {
	Bundle            Bundle
	HostID            string
	NetworkKind       NetworkKind
	NetworkSignature  string
	EngineCaps        engine.EngineCaps
	PreferTCPOnMobile bool
	PinnedHostID      string
	PinnedProtocol    engine.ProtocolKind
	Memory            *CascadeMemory
	OnStage           func(engine.ConnectStage)
}

type CascadeAttempt struct {
	EndpointID string              `json:"endpoint_id"`
	Protocol   engine.ProtocolKind `json:"protocol"`
	Stage      engine.ConnectStage `json:"stage"`
	DurationMs int64               `json:"duration_ms"`
	Err        error               `json:"-"`
	Code       string              `json:"code"`
}

type CascadeResult struct {
	Selected Endpoint         `json:"selected"`
	Protocol engine.ProtocolKind `json:"protocol"`
	Attempts []CascadeAttempt `json:"attempts"`
	Pinned   bool             `json:"pinned"`
}

// StageForProtocol maps a canonical protocol to its human-mappable ConnectStage.
func StageForProtocol(p engine.ProtocolKind) engine.ConnectStage {
	switch p {
	case engine.ProtocolVLESSRealityTCP, engine.ProtocolVLESS:
		return engine.StageCheckingVLESS
	case engine.ProtocolVLESSRealityXHTTP:
		return engine.StageCheckingVLESSXHTTP
	case engine.ProtocolShadowTLSv3:
		return engine.StageTryingShadowTLS
	case engine.ProtocolHysteria2:
		return engine.StageTryingHysteria2
	default:
		return engine.StageProbing
	}
}

func isUDPProtocol(p engine.ProtocolKind) bool {
	return p == engine.ProtocolHysteria2 || p == engine.ProtocolWireGuard
}

func (opts CascadeOptions) isPinnedForHost() bool {
	if opts.PinnedProtocol == "" {
		return false
	}
	return opts.PinnedHostID == "" || opts.HostID == "" || opts.PinnedHostID == opts.HostID
}

// OrderedCandidates returns the deterministic protocol cascade order for the given host
// and network context, skipping engine-unsupported protocols and enforcing Expert Mode pinning.
func OrderedCandidates(opts CascadeOptions) ([]Endpoint, error) {
	var hostEndpoints []Endpoint
	for _, ep := range opts.Bundle.Endpoints {
		if opts.HostID == "" || ep.HostInfo().ID == opts.HostID || ep.ID == opts.HostID {
			hostEndpoints = append(hostEndpoints, ep)
		}
	}
	if len(hostEndpoints) == 0 {
		return nil, ErrNoCascadeCandidates
	}

	// Expert Mode protocol pinning: never silently switch to another protocol!
	if opts.isPinnedForHost() {
		if !opts.EngineCaps.SupportsProtocol(opts.PinnedProtocol) {
			return nil, engine.ErrUnsupportedProtocol
		}
		var pinned []Endpoint
		for _, ep := range hostEndpoints {
			if ep.CanonicalProtocol() == opts.PinnedProtocol {
				pinned = append(pinned, ep)
			}
		}
		if len(pinned) == 0 {
			return nil, ErrPinnedProtocolUnavailable
		}
		sort.SliceStable(pinned, func(i, j int) bool {
			return pinned[i].Priority < pinned[j].Priority
		})
		return pinned, nil
	}

	policy := opts.Bundle.EffectiveCascadePolicy()
	var baseOrder []engine.ProtocolKind
	switch opts.NetworkKind {
	case NetworkMobile:
		if len(policy.MobileOrder) > 0 {
			baseOrder = append(baseOrder, policy.MobileOrder...)
		} else {
			baseOrder = append(baseOrder, policy.DefaultOrder...)
		}
	case NetworkWiFi:
		if len(policy.WiFiOrder) > 0 {
			baseOrder = append(baseOrder, policy.WiFiOrder...)
		} else {
			baseOrder = append(baseOrder, policy.DefaultOrder...)
		}
	default:
		baseOrder = append(baseOrder, policy.DefaultOrder...)
	}

	preferTCP := opts.NetworkKind == NetworkMobile && (policy.PreferTCPOnMobile || opts.PreferTCPOnMobile)
	if preferTCP {
		var tcpProtos, udpProtos []engine.ProtocolKind
		for _, p := range baseOrder {
			if isUDPProtocol(p) {
				udpProtos = append(udpProtos, p)
			} else {
				tcpProtos = append(tcpProtos, p)
			}
		}
		baseOrder = append(tcpProtos, udpProtos...)
	}

	// Promote last working protocol for this network signature to the front
	// (respecting TCP preference on mobile when requested).
	if last, ok := opts.Memory.LastProtocol(opts.NetworkSignature); ok && opts.EngineCaps.SupportsProtocol(last) {
		if !(preferTCP && isUDPProtocol(last)) {
			reordered := make([]engine.ProtocolKind, 0, len(baseOrder)+1)
			reordered = append(reordered, last)
			for _, p := range baseOrder {
				if p != last {
					reordered = append(reordered, p)
				}
			}
			baseOrder = reordered
		}
	}

	rank := make(map[engine.ProtocolKind]int, len(baseOrder))
	for i, p := range baseOrder {
		rank[p] = i
	}

	var compatible []Endpoint
	for _, ep := range hostEndpoints {
		if !opts.EngineCaps.SupportsProtocol(ep.CanonicalProtocol()) {
			continue
		}
		compatible = append(compatible, ep)
	}
	if len(compatible) == 0 {
		return nil, ErrNoCascadeCandidates
	}

	sort.SliceStable(compatible, func(i, j int) bool {
		ri, okI := rank[compatible[i].CanonicalProtocol()]
		if !okI {
			ri = len(baseOrder) + 100
		}
		rj, okJ := rank[compatible[j].CanonicalProtocol()]
		if !okJ {
			rj = len(baseOrder) + 100
		}
		if ri != rj {
			return ri < rj
		}
		return compatible[i].Priority < compatible[j].Priority
	})
	return compatible, nil
}

// RunCascade executes the invisible protocol cascade sequentially within the policy budget:
// first attempt gets FirstAttemptTimeoutMs (~5s), total execution is capped at TotalBudgetMs (<= 20s).
// When Expert Mode pins a protocol, only that protocol is tried (zero silent fallback).
func RunCascade(ctx context.Context, opts CascadeOptions, tryEndpoint func(context.Context, Endpoint) error) (CascadeResult, error) {
	if tryEndpoint == nil {
		return CascadeResult{}, errors.New("cascade probe callback is nil")
	}
	emit := func(stage engine.ConnectStage) {
		if opts.OnStage != nil {
			opts.OnStage(stage)
		}
	}
	emit(engine.StageResolving)

	candidates, err := OrderedCandidates(opts)
	if err != nil {
		return CascadeResult{}, err
	}

	policy := opts.Bundle.EffectiveCascadePolicy()
	totalBudget := time.Duration(policy.TotalBudgetMs) * time.Millisecond
	if totalBudget <= 0 || totalBudget > 20*time.Second {
		totalBudget = 20 * time.Second
	}
	firstTimeout := time.Duration(policy.FirstAttemptTimeoutMs) * time.Millisecond
	if firstTimeout <= 0 || firstTimeout > totalBudget {
		firstTimeout = 5 * time.Second
	}

	budgetCtx, cancelBudget := context.WithTimeout(ctx, totalBudget)
	defer cancelBudget()

	result := CascadeResult{
		Attempts: make([]CascadeAttempt, 0, len(candidates)),
		Pinned:   opts.isPinnedForHost(),
	}

	for i, ep := range candidates {
		if budgetCtx.Err() != nil {
			return result, budgetCtx.Err()
		}
		proto := ep.CanonicalProtocol()
		stage := StageForProtocol(proto)
		emit(stage)

		timeout := firstTimeout
		if i > 0 {
			remaining := len(candidates) - i
			if deadline, ok := budgetCtx.Deadline(); ok {
				left := time.Until(deadline)
				if left <= 0 {
					return result, budgetCtx.Err()
				}
				share := left / time.Duration(remaining)
				if share < timeout && share > 500*time.Millisecond {
					timeout = share
				}
			}
		}

		attemptCtx, cancelAttempt := context.WithTimeout(budgetCtx, timeout)
		started := time.Now()
		attemptErr := tryEndpoint(attemptCtx, ep)
		elapsed := time.Since(started).Milliseconds()
		cancelAttempt()

		attempt := CascadeAttempt{
			EndpointID: ep.ID,
			Protocol:   proto,
			Stage:      stage,
			DurationMs: elapsed,
			Err:        attemptErr,
		}
		if attemptErr == nil {
			attempt.Code = "OK"
			result.Attempts = append(result.Attempts, attempt)
			result.Selected = ep
			result.Protocol = proto
			if !result.Pinned {
				opts.Memory.Remember(opts.NetworkSignature, proto)
			}
			emit(engine.StageEstablishingTUN)
			return result, nil
		}
		if errors.Is(attemptErr, context.DeadlineExceeded) {
			attempt.Code = "TIMEOUT"
		} else if errors.Is(attemptErr, context.Canceled) {
			attempt.Code = "CANCELLED"
		} else {
			attempt.Code = "FAILED"
		}
		result.Attempts = append(result.Attempts, attempt)

		if ctx.Err() != nil {
			return result, ctx.Err()
		}
	}
	return result, ErrCascadeExhausted
}
