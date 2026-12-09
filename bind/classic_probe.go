//go:build engine_singbox

package netapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	boxlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/subscription"
)

type ClassicProbeSession struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	outbound map[string]any
	platform FetchPlatform
}

func NewClassicProbeSession(raw []byte, index int, platform FetchPlatform) (*ClassicProbeSession, error) {
	if platform == nil {
		return nil, fetch.ErrPolicy
	}
	outbound, err := subscription.ImportOutbound(raw, index)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &ClassicProbeSession{ctx: ctx, cancel: cancel, outbound: outbound, platform: platform}, nil
}

func (s *ClassicProbeSession) Cancel() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.outbound)
	s.outbound = nil
}

func (s *ClassicProbeSession) Run() string {
	s.mu.Lock()
	outbound := s.outbound
	s.outbound = nil
	s.mu.Unlock()
	if outbound == nil {
		return "PROBE_CANCELLED"
	}
	defer clear(outbound)
	defer s.Cancel()
	ctx, stop := context.WithTimeout(s.ctx, 9*time.Second)
	defer stop()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.platform.Certificates())) {
		return "FETCH_TRUST_UNAVAILABLE"
	}
	server := outbound["server"].(string)
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", server)
	if err == nil {
		if options, ok := outbound["tls"].(map[string]any); ok && options["server_name"] == nil {
			// Keep TLS identity independent of the policy-checked dial address.
			options["server_name"] = server
		}
		validAttempts := 0
		for _, address := range addresses {
			if ctx.Err() != nil || validAttempts == 3 {
				break
			}
			if !fetch.PublicIP(address.Unmap().String()) {
				continue
			}
			validAttempts++
			outbound["server"] = address.Unmap().String()
			attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
			ok := runClassicProbe(attempt, outbound, s.platform, roots)
			cancel()
			if ok && s.ctx.Err() == nil {
				return "OK"
			}
		}
	}
	if s.ctx.Err() != nil {
		return "PROBE_CANCELLED"
	}
	return "SERVER_UNAVAILABLE"
}

func runClassicProbe(ctx context.Context, outbound map[string]any, platform FetchPlatform, roots *x509.CertPool) bool {
	registry := include.OutboundRegistry()
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, registry)
	ctx = service.ContextWith[adapter.NetworkManager](ctx, &classicProbeNetwork{
		finder: control.NewDefaultInterfaceFinder(),
		socketControl: func(_, _ string, socket syscall.RawConn) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return control.Raw(socket, func(fd uintptr) error { return platform.ProtectNode(int32(fd)) })
		},
	})
	config, err := json.Marshal(outbound)
	if err != nil {
		return false
	}
	var options option.Outbound
	err = singjson.UnmarshalContext(ctx, config, &options)
	clear(config)
	if err != nil {
		return false
	}
	proxy, err := registry.CreateOutbound(ctx, nil, boxlog.NewNOPFactory().Logger(), options.Tag, options.Type, options.Options)
	if err != nil {
		return false
	}
	if closer, ok := proxy.(io.Closer); ok {
		defer closer.Close()
	}
	const host = "backup-api.netode.xyz"
	transport := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 * 1024,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != host+":443" {
				return nil, fetch.ErrPolicy
			}
			return proxy.DialContext(ctx, network, M.ParseSocksaddr(address))
		},
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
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

// Only a protected outbound is needed. This manager never installs routes,
// starts monitors, or allocates an interface.
type classicProbeNetwork struct {
	finder        control.InterfaceFinder
	socketControl control.Func
}

func (*classicProbeNetwork) Start(adapter.StartStage) error                     { return nil }
func (*classicProbeNetwork) Close() error                                       { return nil }
func (*classicProbeNetwork) Initialize([]adapter.RuleSet)                       {}
func (n *classicProbeNetwork) InterfaceFinder() control.InterfaceFinder         { return n.finder }
func (*classicProbeNetwork) UpdateInterfaces() error                            { return nil }
func (*classicProbeNetwork) DefaultNetworkInterface() *adapter.NetworkInterface { return nil }
func (*classicProbeNetwork) NetworkInterfaces() []adapter.NetworkInterface      { return nil }
func (*classicProbeNetwork) AutoDetectInterface() bool                          { return true }
func (n *classicProbeNetwork) AutoDetectInterfaceFunc() control.Func            { return n.socketControl }
func (n *classicProbeNetwork) ProtectFunc() control.Func                        { return n.socketControl }
func (*classicProbeNetwork) DefaultOptions() adapter.NetworkOptions             { return adapter.NetworkOptions{} }
func (*classicProbeNetwork) RegisterAutoRedirectOutputMark(uint32) error        { return os.ErrInvalid }
func (*classicProbeNetwork) AutoRedirectOutputMark() uint32                     { return 0 }
func (*classicProbeNetwork) AutoRedirectOutputMarkFunc() control.Func           { return nil }
func (*classicProbeNetwork) NetworkMonitor() tun.NetworkUpdateMonitor           { return nil }
func (*classicProbeNetwork) InterfaceMonitor() tun.DefaultInterfaceMonitor      { return nil }
func (*classicProbeNetwork) PackageManager() tun.PackageManager                 { return nil }
func (*classicProbeNetwork) NeedWIFIState() bool                                { return false }
func (*classicProbeNetwork) WIFIState() adapter.WIFIState                       { return adapter.WIFIState{} }
func (*classicProbeNetwork) UpdateWIFIState()                                   {}
func (*classicProbeNetwork) ResetNetwork()                                      {}
