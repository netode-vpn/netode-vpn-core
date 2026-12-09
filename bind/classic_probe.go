package netapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/subscription"
	"netode.local/netcore/engine"
)

const (
	classicBatchMaxHosts = 10
	classicBatchCooldown = 5 * time.Minute
)

var (
	classicBatchCooldownMu  sync.Mutex
	classicBatchLastByNet   = map[string]time.Time{}
	ErrClassicBatchCooldown = errors.New("RATE_LIMITED")
)

type ClassicProbeSession struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	spec     *engine.OutboundSpec
	platform FetchPlatform
}

func NewClassicProbeSession(raw []byte, index int, platform FetchPlatform) (*ClassicProbeSession, error) {
	if platform == nil {
		return nil, fetch.ErrPolicy
	}
	spec, err := subscription.ImportOutboundSpec(raw, index)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &ClassicProbeSession{ctx: ctx, cancel: cancel, spec: &spec, platform: platform}, nil
}

func (s *ClassicProbeSession) Cancel() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spec = nil
}

func (s *ClassicProbeSession) Run() string {
	s.mu.Lock()
	spec := s.spec
	s.spec = nil
	s.mu.Unlock()
	if spec == nil {
		return "PROBE_CANCELLED"
	}
	defer s.Cancel()
	ctx, stop := context.WithTimeout(s.ctx, 9*time.Second)
	defer stop()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.platform.Certificates())) {
		return "FETCH_TRUST_UNAVAILABLE"
	}
	code, _ := probeSingleClassicSpec(ctx, s.ctx, *spec, s.platform, roots)
	return code
}

// ClassicBatchProbeItem reports one server's result in a sequential batch URL-test.
type ClassicBatchProbeItem struct {
	Index   int    `json:"index"`
	Code    string `json:"code"`
	RTTMs   *int   `json:"rtt_ms"`
	Quality string `json:"quality"` // "fast" | "slow" | "fail" | "none"
}

type ClassicBatchProbeResult struct {
	State         string                  `json:"state"`
	CheckedCount  int                     `json:"checked_count"`
	TotalCount    int                     `json:"total_count"`
	RetryAfterSec int                     `json:"retry_after_sec"`
	Results       []ClassicBatchProbeItem `json:"results"`
}

// ClassicBatchProbeSession executes a sequential batch URL-test of <= 10 classic servers
// via Engine.DialOutbound with a 5-minute per-network cooldown.
type ClassicBatchProbeSession struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	ran      bool
	indices  []int
	specs    []engine.OutboundSpec
	netKey   string
	platform FetchPlatform
}

// CheckClassicBatchCooldown reports remaining cooldown seconds for the given network signature.
func CheckClassicBatchCooldown(networkSig string, now time.Time) int {
	if networkSig == "" {
		networkSig = "default"
	}
	classicBatchCooldownMu.Lock()
	defer classicBatchCooldownMu.Unlock()
	last, ok := classicBatchLastByNet[networkSig]
	if !ok {
		return 0
	}
	rem := classicBatchCooldown - now.Sub(last)
	if rem <= 0 {
		return 0
	}
	return int((rem + time.Second - 1) / time.Second)
}

func NewClassicBatchProbeSession(raw []byte, indicesRaw []byte, networkSig string, platform FetchPlatform) (*ClassicBatchProbeSession, error) {
	if platform == nil {
		return nil, fetch.ErrPolicy
	}
	var indices []int
	if err := json.Unmarshal(indicesRaw, &indices); err != nil || len(indices) < 1 || len(indices) > classicBatchMaxHosts {
		return nil, fetch.ErrPolicy
	}
	parsed, err := subscription.ParseImport(raw)
	if err != nil {
		return nil, err
	}
	seen := make(map[int]bool, len(indices))
	specs := make([]engine.OutboundSpec, 0, len(indices))
	for _, idx := range indices {
		if idx < 0 || idx >= len(parsed.Endpoints) || seen[idx] {
			return nil, fetch.ErrPolicy
		}
		seen[idx] = true
		specs = append(specs, parsed.Endpoints[idx].Spec)
	}
	if networkSig == "" {
		networkSig = "default"
	}
	if CheckClassicBatchCooldown(networkSig, time.Now()) > 0 {
		return nil, ErrClassicBatchCooldown
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &ClassicBatchProbeSession{
		ctx:      ctx,
		cancel:   cancel,
		indices:  indices,
		specs:    specs,
		netKey:   networkSig,
		platform: platform,
	}, nil
}

func (s *ClassicBatchProbeSession) Cancel() {
	s.cancel()
}

func (s *ClassicBatchProbeSession) Run() ([]byte, error) {
	s.mu.Lock()
	if s.ran {
		s.mu.Unlock()
		return nil, errors.New("PROBE_ALREADY_RUN")
	}
	s.ran = true
	s.mu.Unlock()
	defer s.Cancel()

	now := time.Now()
	if rem := CheckClassicBatchCooldown(s.netKey, now); rem > 0 {
		return json.Marshal(ClassicBatchProbeResult{
			State:         "failed",
			TotalCount:    len(s.indices),
			RetryAfterSec: rem,
			Results:       []ClassicBatchProbeItem{},
		})
	}
	classicBatchCooldownMu.Lock()
	classicBatchLastByNet[s.netKey] = now
	classicBatchCooldownMu.Unlock()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.platform.Certificates())) {
		return json.Marshal(ClassicBatchProbeResult{
			State:      "failed",
			TotalCount: len(s.indices),
			Results:    []ClassicBatchProbeItem{},
		})
	}

	out := ClassicBatchProbeResult{
		State:      "done",
		TotalCount: len(s.indices),
		Results:    make([]ClassicBatchProbeItem, 0, len(s.indices)),
	}
	for i, spec := range s.specs {
		if s.ctx.Err() != nil {
			out.State = "cancelled"
			break
		}
		itemCtx, stop := context.WithTimeout(s.ctx, 6*time.Second)
		code, rtt := probeSingleClassicSpec(itemCtx, s.ctx, spec, s.platform, roots)
		stop()
		quality := "fail"
		var rttPtr *int
		if code == "OK" {
			ms := int(rtt.Milliseconds())
			rttPtr = &ms
			if ms <= 450 {
				quality = "fast"
			} else {
				quality = "slow"
			}
		} else if code == "PROBE_CANCELLED" {
			out.State = "cancelled"
			break
		}
		out.CheckedCount++
		out.Results = append(out.Results, ClassicBatchProbeItem{
			Index:   s.indices[i],
			Code:    code,
			RTTMs:   rttPtr,
			Quality: quality,
		})
	}
	return json.Marshal(out)
}

func probeSingleClassicSpec(ctx, rootCtx context.Context, spec engine.OutboundSpec, platform FetchPlatform, roots *x509.CertPool) (string, time.Duration) {
	eng, err := engine.Default()
	if err != nil {
		return "SERVER_UNAVAILABLE", 0
	}
	if !eng.Caps().SupportsProtocol(spec.Protocol) {
		return "PROTOCOL_UNSUPPORTED", 0
	}

	server := spec.Server
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", server)
	if err == nil {
		if spec.TLS != nil && spec.TLS.ServerName == "" {
			// Keep TLS identity independent of the policy-checked dial IP.
			tlsCopy := *spec.TLS
			tlsCopy.ServerName = server
			spec.TLS = &tlsCopy
		}
		if spec.Hysteria2 != nil && spec.Hysteria2.ServerName == "" {
			hyCopy := *spec.Hysteria2
			hyCopy.ServerName = server
			spec.Hysteria2 = &hyCopy
		}
		validAttempts := 0
		for _, address := range addresses {
			if ctx.Err() != nil || validAttempts == 3 {
				break
			}
			ipStr := address.Unmap().String()
			if !fetch.PublicIP(ipStr) {
				continue
			}
			validAttempts++
			attemptSpec := spec
			attemptSpec.Server = ipStr
			attemptCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			started := time.Now()
			ok := runClassicProbeWithEngine(attemptCtx, eng, attemptSpec, platform, roots)
			elapsed := time.Since(started)
			cancel()
			if ok && rootCtx.Err() == nil {
				return "OK", elapsed
			}
		}
	}
	if rootCtx.Err() != nil {
		return "PROBE_CANCELLED", 0
	}
	return "SERVER_UNAVAILABLE", 0
}

func runClassicProbeWithEngine(ctx context.Context, eng engine.Engine, spec engine.OutboundSpec, platform FetchPlatform, roots *x509.CertPool) bool {
	const host = "backup-api.netode.xyz"
	hooks := fetchPlatformHooks{platform: platform}
	transport := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 * 1024,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != host+":443" {
				return nil, fetch.ErrPolicy
			}
			return eng.DialOutbound(ctx, spec, address, hooks)
		},
	}
	defer transport.CloseIdleConnections()
	client := http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+fetch.ProbePath, nil)
	if err != nil {
		return false
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > fetch.ProbeSize {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, fetch.ProbeSize+1))
	return err == nil && fetch.ValidProbeBody(body)
}
