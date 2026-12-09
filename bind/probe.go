//go:build engine_singbox

package netapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
	"sync"
	"syscall"
	"time"
)

type ProbePlatform interface {
	ProtectNode(fd int32) error
	BindCurrent(fd int32) error
	Certificates() string
}
type ProbeSession struct {
	mu             sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	ran            bool
	state          []byte
	pin            trust.Root
	scope          envelope.Scope
	sample         cache.Sample
	ids            []string
	connect        bool
	preferFirst    bool
	created        time.Time
	current        string
	platform       ProbePlatform
	compareCurrent bool
}

func NewProbeSession(state, pinnedRoot, scopeRaw, clock, endpointIDs []byte, connect, preferFirst bool, current string, platform ProbePlatform) (*ProbeSession, error) {
	pin, e := trust.DecodeRoot(pinnedRoot)
	if e != nil {
		return nil, errors.New("TRUST_UNCONFIGURED")
	}
	var scope envelope.Scope
	var sample cache.Sample
	var ids []string
	if platform == nil || envelope.DecodeStrict(scopeRaw, &scope) != nil || envelope.DecodeStrict(clock, &sample) != nil || envelope.DecodeStrict(endpointIDs, &ids) != nil {
		return nil, errors.New("INVALID_REQUEST")
	}
	if _, _, e = cache.PrepareServerProbe(state, pin, scope, sample, ids); e != nil {
		return nil, errors.New(cache.Code(e))
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &ProbeSession{ctx: ctx, cancel: cancel, state: append([]byte(nil), state...), pin: pin, scope: scope, sample: sample, ids: ids, connect: connect, preferFirst: preferFirst, created: time.Now(), current: current, platform: platform}, nil
}

// Internal diagnostic opt-in; never used for connect/automatic server selection.
func (s *ProbeSession) EnableCurrentComparison() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ran || s.ctx.Err() != nil || s.connect || s.current == "" {
		return errors.New("PROBE_COMPARISON_REJECTED")
	}
	s.compareCurrent = true
	return nil
}
func (s *ProbeSession) Cancel() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ran {
		clear(s.state)
		s.state = nil
	}
}
func (s *ProbeSession) Run() ([]byte, error) {
	s.mu.Lock()
	if s.ran {
		s.mu.Unlock()
		return nil, errors.New("PROBE_ALREADY_RUN")
	}
	s.ran = true
	compareCurrent := s.compareCurrent
	s.mu.Unlock()
	defer s.Cancel()
	defer clear(s.state)
	sample := s.sample
	sample.Elapsed += time.Since(s.created).Milliseconds()
	nodes, manifest, e := cache.PrepareServerProbe(s.state, s.pin, s.scope, sample, s.ids)
	if e != nil {
		return nil, errors.New(cache.Code(e))
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.platform.Certificates())) {
		return nil, errors.New("FETCH_TRUST_UNAVAILABLE")
	}
	c := fetch.Client{Roots: roots, Edges: manifest.Edges, Nodes: nodes, Dial: func(ctx context.Context, node profile.Endpoint, target string) (net.Conn, error) {
		if node.ID != s.current || s.current == "" {
			return dialNode(ctx, node, target, s.platform)
		}
		d := net.Dialer{ControlContext: func(ctx context.Context, network, address string, raw syscall.RawConn) error {
			var bindErr error
			e := raw.Control(func(fd uintptr) { bindErr = s.platform.BindCurrent(int32(fd)) })
			if e != nil {
				return e
			}
			return bindErr
		}}
		return d.DialContext(ctx, "tcp", target)
	}}
	probeCtx := s.ctx
	if compareCurrent {
		var cancel context.CancelFunc
		probeCtx, cancel = context.WithTimeout(s.ctx, 45*time.Second)
		defer cancel()
	}
	results := c.ProbeServers(probeCtx, s.connect, s.preferFirst)
	if compareCurrent && probeCtx.Err() == nil {
		rateLimited := false
		for _, result := range results {
			rateLimited = rateLimited || result.Code == "RATE_LIMITED"
		}
		if !rateLimited {
			fresh := c
			fresh.Dial = func(ctx context.Context, node profile.Endpoint, target string) (net.Conn, error) {
				return dialNode(ctx, node, target, s.platform)
			}
			for i := range results {
				if results[i].EndpointID == s.current {
					results[i] = fresh.CompareFailedCurrent(probeCtx, s.current, results[i])
					break
				}
			}
		}
	}
	code := "OK"
	if s.ctx.Err() != nil {
		code = "PROBE_CANCELLED"
		results = nil
	}
	// Reject an elapsed paid deadline even if the endpoint answered during the budget.
	sample = s.sample
	sample.Elapsed += time.Since(s.created).Milliseconds()
	if _, _, e = cache.PrepareServerProbe(s.state, s.pin, s.scope, sample, s.ids); e != nil {
		code = cache.Code(e)
		results = nil
	}
	return json.Marshal(map[string]any{"code": code, "results": results})
}
