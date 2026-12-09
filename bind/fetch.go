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
	"netode.local/netcore/common/update"
	"os"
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
	apk     *update.Artifact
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
	var apk *update.Artifact
	if params.Operation == "app_update_apk" {
		target, _ := update.DecodeTarget(params.UpdateTarget)
		apk, err = cache.SelectUpdate(state, pin, sample, target)
		if err != nil {
			return nil, errors.New(cache.Code(err))
		}
		if apk == nil || apk.SHA256 != params.UpdateSHA256 {
			return nil, errors.New("UPDATE_CHANGED")
		}
	}
	prepare := cache.PrepareFetch
	if params.UsesPublicTransport() {
		prepare = cache.PrepareMobileFetch
	}
	nodes, manifest, err := prepare(state, pin, scope, sample)
	if err != nil {
		return nil, errors.New(cache.Code(err))
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(platform.Certificates())) {
		return nil, errors.New("FETCH_TRUST_UNAVAILABLE")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &FetchSession{ctx: ctx, cancel: cancel, params: params, state: append([]byte{}, state...), pin: pin, scope: scope, sample: sample, created: time.Now(), apk: apk}
	s.client = fetch.Client{Roots: roots, Nodes: nodes, Edges: manifest.Edges, Dial: func(ctx context.Context, node profile.Endpoint, address string) (net.Conn, error) {
		return dialNode(ctx, node, address, platform)
	}, Validate: s.validate}
	if params.UsesPublicTransport() {
		if fetch.ValidateMobileRealm("production", "api_health", manifest.Edges) != nil {
			cancel()
			clear(s.state)
			return nil, errors.New("FETCH_POLICY_REJECTED")
		}
		s.client.MobileRealm = "production"
		s.client.DirectDial = func(ctx context.Context, target string) (net.Conn, error) {
			ip, port, err := net.SplitHostPort(target)
			if err != nil || port != "443" || !fetch.PublicIP(ip) {
				return nil, fetch.ErrPolicy
			}
			dialer := net.Dialer{ControlContext: func(ctx context.Context, _ string, _ string, raw syscall.RawConn) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				var protectErr error
				if err := raw.Control(func(fd uintptr) { protectErr = platform.ProtectNode(int32(fd)) }); err != nil {
					return err
				}
				return protectErr
			}}
			return dialer.DialContext(ctx, "tcp", target)
		}
	}
	return s, nil
}
func (s *FetchSession) Cancel() {
	s.once.Do(s.cancel)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ran {
		clear(s.state)
		s.params.Bearer = ""
		clear(s.params.Report)
		clear(s.params.Ticket)
		s.client.Nodes = nil
	}
}
func (s *FetchSession) Run() ([]byte, error) {
	if s.apk != nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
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
	clear(s.params.Report)
	clear(s.params.Ticket)
	s.client.Nodes = nil
	return encoded, err
}

// RunAPK streams to an application-owned temporary file.
func (s *FetchSession) RunAPK(path string) (string, error) {
	s.mu.Lock()
	if s.ran || s.apk == nil {
		s.mu.Unlock()
		return "", errors.New("FETCH_POLICY_REJECTED")
	}
	s.ran = true
	s.mu.Unlock()
	defer s.Cancel()
	defer clear(s.state)
	defer func() { s.client.Nodes = nil }()
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("UPDATE_STORAGE_FAILED")
	}
	status := s.client.DownloadAPK(s.ctx, *s.apk, file)
	if err := file.Close(); err != nil && status == "OK" {
		return "", errors.New("UPDATE_STORAGE_FAILED")
	}
	return status, nil
}
func (s *FetchSession) validate(body []byte, node profile.Endpoint) error {
	if s.ctx.Err() != nil {
		return s.ctx.Err()
	}
	switch s.params.Operation {
	case "diagnostic_report", "anonymous_support":
		return fetch.ValidateDiagnosticReceipt(body, s.params.Idempotency)
	case "registration_caps":
		var caps struct {
			V       int   `json:"v"`
			Enabled *bool `json:"registration_enabled"`
		}
		if envelope.ExactMembers(body, "v", "registration_enabled") != nil || envelope.DecodeStrict(body, &caps) != nil || caps.V != 1 || caps.Enabled == nil {
			return fetch.ErrPolicy
		}
	case "profile", "app_update_manifest", "app_update_policy":
		op := "install_profile"
		if s.params.Operation == "app_update_manifest" {
			op = "install_update_manifest"
		}
		if s.params.Operation == "app_update_policy" {
			op = "install_update_policy"
		}
		request, err := json.Marshal(map[string]any{"v": 2, "id": "fetch-verify", "op": op, "params": map[string]any{"envelope": json.RawMessage(body)}})
		if err != nil {
			return fetch.ErrPolicy
		}
		sample := s.sample
		sample.Elapsed += time.Since(s.created).Milliseconds()
		result, err := cache.Apply(s.state, request, s.pin, s.scope, sample)
		clear(result.State)
		return err
	case "api_health":
		var denied struct {
			V     int    `json:"v"`
			Error string `json:"error"`
		}
		if envelope.ExactMembers(body, "v", "error") != nil || envelope.DecodeStrict(body, &denied) != nil || denied.V != 1 || denied.Error != "invalid_token" {
			return fetch.ErrPolicy
		}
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
