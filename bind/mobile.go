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
	"time"
)

type MobilePlatform interface {
	ProtectNode(fd int32) error
	Certificates() string
	Proof(method, target, access, nonce string) (string, error)
}
type MobileSession struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	ran      bool
	client   fetch.Client
	request  fetch.MobileRequest
	platform MobilePlatform
	thumb    string
	now      int64
	state    []byte
}

func NewMobileSession(state, request, pinnedRoot, cacheScope, sessionScope, clock []byte, thumb string, platform MobilePlatform) (*MobileSession, error) {
	if platform == nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
	root, e := trust.DecodeRoot(pinnedRoot)
	if e != nil {
		return nil, errors.New("TRUST_UNCONFIGURED")
	}
	var scope envelope.Scope
	var sample cache.Sample
	if envelope.DecodeStrict(cacheScope, &scope) != nil || envelope.DecodeStrict(clock, &sample) != nil {
		return nil, errors.New("INVALID_CONTEXT")
	}
	r, e := fetch.ParseMobile(request)
	if e != nil {
		return nil, e
	}
	var expected envelope.Scope
	if envelope.DecodeStrict(sessionScope, &expected) != nil || expected.DeviceKeyThumbprint != thumb || expected.ProfileVariant != "singbox-v1" {
		return nil, errors.New("INVALID_CONTEXT")
	}
	nodes, m, e := cache.PrepareFetch(state, root, scope, sample)
	if e != nil {
		return nil, errors.New(cache.Code(e))
	}
	now, e := cache.CurrentTime(state, root, sample)
	if e != nil {
		return nil, errors.New(cache.Code(e))
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(platform.Certificates())) {
		return nil, errors.New("FETCH_TRUST_UNAVAILABLE")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &MobileSession{ctx: ctx, cancel: cancel, request: r, platform: platform, thumb: thumb, now: now, state: append([]byte(nil), state...)}
	created := time.Now()
	s.client = fetch.Client{Nodes: nodes, Edges: m.Edges, Roots: roots, Dial: func(ctx context.Context, n profile.Endpoint, target string) (net.Conn, error) {
		return dialNode(ctx, n, target, platform)
	}, Validate: func(body []byte, _ profile.Endpoint) error {
		if r.Operation == "profile" {
			req, _ := json.Marshal(map[string]any{"v": 2, "id": "mobile-verify", "op": "install_profile", "params": map[string]any{"envelope": json.RawMessage(body)}})
			latest := sample
			latest.Elapsed += time.Since(created).Milliseconds()
			_, e := cache.Apply(s.state, req, root, expected, latest)
			return e
		}
		_, e := fetch.ParseLabTokens(body, thumb, now+int64(time.Since(created).Seconds()))
		return e
	}}
	return s, nil
}
func (s *MobileSession) Cancel() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ran {
		clear(s.state)
		s.state = nil
		s.request = fetch.MobileRequest{}
		s.platform = nil
		s.client.Nodes = nil
		s.client.Dial = nil
		s.client.Validate = nil
	}
}
func (s *MobileSession) Run() ([]byte, error) {
	s.mu.Lock()
	if s.ran {
		s.mu.Unlock()
		return nil, errors.New("FETCH_ALREADY_RUN")
	}
	s.ran = true
	s.mu.Unlock()
	defer s.cancel()
	defer func() {
		clear(s.state)
		s.state = nil
		s.request = fetch.MobileRequest{}
		s.platform = nil
		s.client = fetch.Client{}
	}()
	if s.ctx.Err() != nil {
		return json.Marshal(fetch.Result{Code: "FETCH_CANCELLED", Attempts: []fetch.Attempt{}})
	}
	r := s.client.RunMobile(s.ctx, s.request, func(method, target, access, nonce string) (string, error) {
		if s.ctx.Err() != nil {
			return "", s.ctx.Err()
		}
		return s.platform.Proof(method, target, access, nonce)
	})
	if s.ctx.Err() != nil {
		clear(r.Body)
		r.Body = nil
		r.Code = "FETCH_CANCELLED"
	}
	raw, e := json.Marshal(r)
	clear(r.Body)
	return raw, e
}
func ValidateMobileTokens(raw []byte, thumb string, now int64) ([]byte, error) {
	r, e := fetch.ParseLabTokens(raw, thumb, now)
	if e != nil {
		return nil, errors.New("SESSION_RESPONSE_REJECTED")
	}
	return json.Marshal(r)
}
func StoredProfileScope(raw, pinnedRoot []byte) ([]byte, error) {
	root, e := trust.DecodeRoot(pinnedRoot)
	if e != nil {
		return nil, e
	}
	scope, ok, e := cache.StoredScope(raw, root)
	if e != nil {
		return nil, e
	}
	if !ok {
		return nil, nil
	}
	return json.Marshal(scope)
}
func CoreTime(raw, pinnedRoot, clock []byte) (int64, error) {
	root, e := trust.DecodeRoot(pinnedRoot)
	if e != nil {
		return 0, e
	}
	var sample cache.Sample
	if envelope.DecodeStrict(clock, &sample) != nil {
		return 0, errors.New("INVALID_CONTEXT")
	}
	return cache.CurrentTime(raw, root, sample)
}
