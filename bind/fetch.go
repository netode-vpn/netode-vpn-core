//go:build engine_singbox

package netapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	stls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"net"
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Android protects/binds external sockets. Legacy reads use VPN nodes; the
// production mobile session also permits root-authorized direct API sockets.
type FetchPlatform interface {
	ProtectNode(fd int32) error
	Certificates() string
}
type FetchSession struct {
	ctx     context.Context
	cancel  context.CancelFunc
	once    sync.Once
	mu      sync.Mutex
	ran     bool
	client  fetch.Client
	params  fetch.Params
	state   []byte
	pin     trust.Root
	scope   envelope.Scope
	sample  cache.Sample
	created time.Time
}

func NewFetchSession(state, request, pinnedRoot, sessionScope, clock []byte, platform FetchPlatform) (*FetchSession, error) {
	if platform == nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
	pin, err := trust.DecodeRoot(pinnedRoot)
	if err != nil {
		return nil, errors.New("TRUST_UNCONFIGURED")
	}
	var scope envelope.Scope
	var sample cache.Sample
	if envelope.DecodeStrict(sessionScope, &scope) != nil || envelope.DecodeStrict(clock, &sample) != nil {
		return nil, errors.New("INVALID_CONTEXT")
	}
	req, err := cache.ParseRequest(request)
	if err != nil || req.Op != "fetch" {
		return nil, errors.New("INVALID_REQUEST")
	}
	params, err := fetch.ParseParams(req.Params)
	if err != nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
	nodes, manifest, err := cache.PrepareFetch(state, pin, scope, sample)
	if err != nil {
		return nil, errors.New(cache.Code(err))
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(platform.Certificates())) {
		return nil, errors.New("FETCH_TRUST_UNAVAILABLE")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &FetchSession{ctx: ctx, cancel: cancel, params: params, state: append([]byte{}, state...), pin: pin, scope: scope, sample: sample, created: time.Now()}
	s.client = fetch.Client{Roots: roots, Nodes: nodes, Edges: manifest.Edges, Dial: func(ctx context.Context, node profile.Endpoint, address string) (net.Conn, error) {
		return dialNode(ctx, node, address, platform)
	}, Validate: s.validate}
	return s, nil
}
func (s *FetchSession) Cancel() {
	s.once.Do(s.cancel)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ran {
		clear(s.state)
		s.params.Bearer = ""
		s.client.Nodes = nil
	}
}
func (s *FetchSession) Run() ([]byte, error) {
	s.mu.Lock()
	if s.ran {
		s.mu.Unlock()
		return nil, errors.New("FETCH_ALREADY_RUN")
	}
	s.ran = true
	s.mu.Unlock()
	defer s.Cancel()
	defer clear(s.state)
	result := s.client.Run(s.ctx, s.params)
	if s.params.Operation == "lab_trace" {
		result.EgressMatchesNode = result.Code == "OK"
		clear(result.Body)
		result.Body = nil
	}
	if s.ctx.Err() != nil {
		clear(result.Body)
		result.Body = nil
		result.Code = "FETCH_CANCELLED"
	}
	encoded, err := json.Marshal(result)
	clear(result.Body)
	s.params.Bearer = ""
	s.client.Nodes = nil
	return encoded, err
}
func (s *FetchSession) validate(body []byte, node profile.Endpoint) error {
	if s.ctx.Err() != nil {
		return s.ctx.Err()
	}
	switch s.params.Operation {
	case "profile":
		request, _ := json.Marshal(map[string]any{"v": 2, "id": "fetch-verify", "op": "install_profile", "params": map[string]any{"envelope": json.RawMessage(body)}})
		sample := s.sample
		sample.Elapsed += time.Since(s.created).Milliseconds()
		_, err := cache.Apply(s.state, request, s.pin, s.scope, sample)
		return err
	case "health":
		var health struct {
			V      int    `json:"v"`
			Status string `json:"status"`
		}
		if envelope.ExactMembers(body, "v", "status") != nil || envelope.DecodeStrict(body, &health) != nil || health.V != 1 || health.Status != "ok" {
			return fetch.ErrPolicy
		}
	case "lab_trace":
		for _, line := range strings.Split(string(body), "\n") {
			if strings.HasPrefix(line, "ip=") && strings.TrimSpace(strings.TrimPrefix(line, "ip=")) == node.Server {
				return nil
			}
		}
		return fetch.ErrPolicy
	}
	return nil
}
func dialNode(ctx context.Context, node profile.Endpoint, address string, platform FetchPlatform) (net.Conn, error) {
	if _, err := node.Compose(); err != nil {
		return nil, err
	}
	destinationIP, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" || !fetch.PublicIP(destinationIP) {
		return nil, fetch.ErrPolicy
	}
	dialer := net.Dialer{ControlContext: func(ctx context.Context, network, address string, raw syscall.RawConn) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var protectErr error
		if err := raw.Control(func(fd uintptr) { protectErr = platform.ProtectNode(int32(fd)) }); err != nil {
			return err
		}
		return protectErr
	}}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(node.Server, strconv.Itoa(int(node.Port))))
	if err != nil {
		return nil, err
	}
	owned := false
	defer func() {
		if !owned {
			_ = raw.Close()
		}
	}()
	context.AfterFunc(ctx, func() { _ = raw.Close() })
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	config, err := stls.NewClient(ctx, logger.NOP(), node.Server, option.OutboundTLSOptions{
		Enabled: true, ServerName: node.TLS.ServerName,
		UTLS:    &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		Reality: &option.OutboundRealityOptions{Enabled: true, PublicKey: node.TLS.PublicKey, ShortID: node.TLS.ShortID},
	})
	if err != nil {
		return nil, err
	}
	secure, err := stls.ClientHandshake(ctx, raw, config)
	if err != nil {
		return nil, err
	}
	client, err := vless.NewClient(node.VLESS.UUID, node.VLESS.Flow, logger.NOP())
	if err != nil {
		return nil, err
	}
	conn, err := client.DialEarlyConn(secure, M.ParseSocksaddr(address))
	if err != nil {
		return nil, err
	}
	owned = true
	return conn, nil
}
