package netapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/subscription"
	"netode.local/netcore/engine"
)

const (
	classicBatchMaxHosts       = 10
	classicBatchCooldown       = 2 * time.Second
	classicBatchMaxConcurrency = 3
	classicBatchBudget         = 25 * time.Second
	classicServerTimeout       = 6 * time.Second
	classicAttemptTimeout      = 5 * time.Second
	classicPrimaryHostTimeout  = 2500 * time.Millisecond
)

var (
	classicProbeHosts = []string{
		"backup-api.netode.xyz",
		"backup-api-2.lumensys.vip",
	}
	classicBatchCooldownMu  sync.Mutex
	classicBatchLastByNet   = map[string]time.Time{}
	ErrClassicBatchCooldown = errors.New("RATE_LIMITED")

	// Overridable in unit tests to verify worker pool, progress, and RTT calculation offline.
	classicSpecProbeFn = probeSingleClassicSpec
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
	code, _ := classicSpecProbeFn(ctx, s.ctx, *spec, s.platform, roots)
	return code
}

// ClassicBatchProbeItem reports one server's result in a batch URL-test.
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

// ClassicBatchProbeSession executes a bounded-parallel batch URL-test of <= 10 classic servers
// via Engine.DialOutbound with a short per-network anti-spam cooldown.
type ClassicBatchProbeSession struct {
	mu           sync.Mutex
	ctx          context.Context
	cancel       context.CancelFunc
	ran          bool
	indices      []int
	specs        []engine.OutboundSpec
	netKey       string
	platform     FetchPlatform
	checkedCount atomic.Int32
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

// CheckedCount returns the live number of completed servers while Run() is executing.
func (s *ClassicBatchProbeSession) CheckedCount() int32 {
	return s.checkedCount.Load()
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

	batchCtx, cancelBatch := context.WithTimeout(s.ctx, classicBatchBudget)
	defer cancelBatch()

	total := len(s.specs)
	workers := classicBatchMaxConcurrency
	if total < workers {
		workers = total
	}
	slots := make([]ClassicBatchProbeItem, total)
	filled := make([]bool, total)
	jobs := make(chan int, total)
	for i := 0; i < total; i++ {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := range jobs {
				if batchCtx.Err() != nil {
					return
				}
				itemCtx, stop := context.WithTimeout(batchCtx, classicServerTimeout)
				code, rtt := classicSpecProbeFn(itemCtx, s.ctx, s.specs[i], s.platform, roots)
				stop()
				if code == "PROBE_CANCELLED" || s.ctx.Err() != nil {
					return
				}
				quality := "fail"
				var rttPtr *int
				if code == "OK" {
					ms := int(rtt.Milliseconds())
					if ms < 1 {
						ms = 1
					}
					rttPtr = &ms
					if ms <= 450 {
						quality = "fast"
					} else {
						quality = "slow"
					}
				}
				slots[i] = ClassicBatchProbeItem{
					Index:   s.indices[i],
					Code:    code,
					RTTMs:   rttPtr,
					Quality: quality,
				}
				filled[i] = true
				s.checkedCount.Add(1)
			}
		}()
	}
	wg.Wait()

	out := ClassicBatchProbeResult{
		State:      "done",
		TotalCount: total,
		Results:    make([]ClassicBatchProbeItem, 0, total),
	}
	if s.ctx.Err() != nil {
		out.State = "cancelled"
	}
	for i := 0; i < total; i++ {
		if filled[i] {
			out.Results = append(out.Results, slots[i])
		}
	}
	out.CheckedCount = len(out.Results)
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
			attemptCtx, cancel := context.WithTimeout(ctx, classicAttemptTimeout)
			ok, rtt := runClassicProbeWithEngine(attemptCtx, eng, attemptSpec, platform, roots)
			cancel()
			if ok && rootCtx.Err() == nil {
				return "OK", rtt
			}
		}
	}
	if rootCtx.Err() != nil {
		return "PROBE_CANCELLED", 0
	}
	return "SERVER_UNAVAILABLE", 0
}

func runClassicProbeWithEngine(ctx context.Context, eng engine.Engine, spec engine.OutboundSpec, platform FetchPlatform, roots *x509.CertPool) (bool, time.Duration) {
	hooks := fetchPlatformHooks{platform: platform}
	for idx, host := range classicProbeHosts {
		if ctx.Err() != nil {
			break
		}
		hostCtx := ctx
		var cancel context.CancelFunc
		if idx < len(classicProbeHosts)-1 {
			hostCtx, cancel = context.WithTimeout(ctx, classicPrimaryHostTimeout)
		}
		ok, rtt := runClassicProbeAgainstHost(hostCtx, eng, spec, host, hooks, roots)
		if cancel != nil {
			cancel()
		}
		if ok {
			return true, rtt
		}
	}
	return false, 0
}

func runClassicProbeAgainstHost(ctx context.Context, eng engine.Engine, spec engine.OutboundSpec, host string, hooks fetchPlatformHooks, roots *x509.CertPool) (bool, time.Duration) {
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
	return executeLightProbeRequest(ctx, transport, "https://"+host+fetch.ProbePath)
}

func executeLightProbeRequest(ctx context.Context, transport http.RoundTripper, targetURL string) (bool, time.Duration) {
	client := http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	started := time.Now()
	var wroteRequest time.Time
	var firstByteFromWrite time.Duration
	var firstByteTotal time.Duration
	traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) {
			if wroteRequest.IsZero() {
				wroteRequest = time.Now()
			}
		},
		GotFirstResponseByte: func() {
			now := time.Now()
			firstByteTotal = now.Sub(started)
			if !wroteRequest.IsZero() {
				firstByteFromWrite = now.Sub(wroteRequest)
			}
		},
	})
	request, err := http.NewRequestWithContext(traceCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false, 0
	}
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Range", fmt.Sprintf("bytes=0-%d", fetch.ProbeLightSize-1))
	response, err := client.Do(request)
	if err != nil {
		return false, 0
	}
	defer response.Body.Close()

	var valid bool
	switch response.StatusCode {
	case http.StatusPartialContent:
		if response.ContentLength > fetch.ProbeLightSize {
			return false, 0
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, fetch.ProbeLightSize+1))
		valid = err == nil && fetch.ValidProbePrefix(body, fetch.ProbeLightSize)
		clear(body)
	case http.StatusOK:
		if response.ContentLength > fetch.ProbeSize {
			return false, 0
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, fetch.ProbeSize+1))
		valid = err == nil && fetch.ValidProbeBody(body)
		clear(body)
	default:
		return false, 0
	}
	if !valid {
		return false, 0
	}
	rtt := firstByteFromWrite
	if rtt <= 0 {
		rtt = firstByteTotal
	}
	if rtt < time.Millisecond {
		rtt = time.Millisecond
	}
	return true, rtt
}
