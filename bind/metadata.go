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

type MetadataSession struct {
	mu          sync.Mutex
	ran         bool
	ctx         context.Context
	cancel      context.CancelFunc
	client      fetch.Client
	state       []byte
	routingOnly bool
	releasePath string
}

func NewMetadataSession(state, pinnedRoot, scopeRaw, clock []byte, platform FetchPlatform) (*MetadataSession, error) {
	return newMetadataSession(state, pinnedRoot, scopeRaw, clock, platform, "")
}

func NewReleaseMetadataSession(state, pinnedRoot, scopeRaw, clock []byte, platform FetchPlatform) (*MetadataSession, error) {
	return newMetadataSession(state, pinnedRoot, scopeRaw, clock, platform, fetch.ReleaseMetadataPath)
}

func NewRecoveryReleaseMetadataSession(state, pinnedRoot, scopeRaw, clock []byte, platform FetchPlatform) (*MetadataSession, error) {
	return newMetadataSession(state, pinnedRoot, scopeRaw, clock, platform, fetch.RecoveryReleaseMetadataPath)
}

func newMetadataSession(state, pinnedRoot, scopeRaw, clock []byte, platform FetchPlatform, releasePath string) (*MetadataSession, error) {
	created := time.Now()
	if platform == nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
	pin, err := trust.DecodeRoot(pinnedRoot)
	if err != nil {
		return nil, errors.New("TRUST_UNCONFIGURED")
	}
	var scope envelope.Scope
	var sample cache.Sample
	if envelope.DecodeStrict(scopeRaw, &scope) != nil || envelope.DecodeStrict(clock, &sample) != nil {
		return nil, errors.New("INVALID_CONTEXT")
	}
	nodes, m, routingOnly, err := cache.PrepareMetadataFetch(state, pin, scope, sample)
	if err != nil {
		return nil, errors.New(cache.Code(err))
	}
	if fetch.ValidateMobileRealm("production", "metadata", m.Edges) != nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(platform.Certificates())) {
		return nil, errors.New("FETCH_TRUST_UNAVAILABLE")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &MetadataSession{ctx: ctx, cancel: cancel, state: append([]byte(nil), state...), routingOnly: routingOnly, releasePath: releasePath}
	s.client = fetch.Client{MobileRealm: "production", Nodes: nodes, Edges: m.Edges, Roots: roots,
		Dial: func(ctx context.Context, n profile.Endpoint, target string) (net.Conn, error) {
			return dialNode(ctx, n, target, platform)
		},
		DirectDial: func(ctx context.Context, target string) (net.Conn, error) {
			ip, port, e := net.SplitHostPort(target)
			if e != nil || port != "443" || !fetch.PublicIP(ip) {
				return nil, fetch.ErrPolicy
			}
			dialer := net.Dialer{ControlContext: func(ctx context.Context, _, _ string, raw syscall.RawConn) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				var e error
				if failure := raw.Control(func(fd uintptr) { e = platform.ProtectNode(int32(fd)) }); failure != nil {
					return failure
				}
				return e
			}}
			return dialer.DialContext(ctx, "tcp", target)
		}, Validate: func(body []byte, _ profile.Endpoint) error {
			request, _ := json.Marshal(map[string]any{"v": 2, "id": "metadata-verify", "op": "install_metadata", "params": map[string]any{"bundle": json.RawMessage(body)}})
			latest := sample
			latest.Elapsed += time.Since(created).Milliseconds()
			r, e := cache.Apply(s.state, request, pin, scope, latest)
			clear(r.State)
			return e
		}}
	return s, nil
}

func (s *MetadataSession) Cancel() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ran {
		clear(s.state)
		s.state = nil
		s.client = fetch.Client{}
	}
}
func (s *MetadataSession) Run() ([]byte, error) {
	s.mu.Lock()
	if s.ran {
		s.mu.Unlock()
		return nil, errors.New("FETCH_ALREADY_RUN")
	}
	s.ran = true
	s.mu.Unlock()
	defer func() { s.cancel(); clear(s.state); s.state = nil; s.client = fetch.Client{} }()
	var r fetch.Result
	switch s.releasePath {
	case fetch.RecoveryReleaseMetadataPath:
		r = s.client.RunRecoveryReleaseMetadata(s.ctx)
	case fetch.ReleaseMetadataPath:
		r = s.client.RunReleaseMetadata(s.ctx)
	default:
		r = s.client.RunRoutingMetadata(s.ctx, !s.routingOnly)
	}
	defer clear(r.Body)
	if s.ctx.Err() != nil {
		clear(r.Body)
		r.Body = nil
		r.Code = "FETCH_CANCELLED"
	}
	return json.Marshal(r)
}
