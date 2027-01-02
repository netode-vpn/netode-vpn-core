package netapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync"
	"syscall"
	"time"

	"netode.local/netcore/common/fetch"
)

const (
	activeRttTotalTimeout   = 4 * time.Second
	activeRttPrimaryTimeout = 2500 * time.Millisecond
)

var activeRttHosts = []string{
	"backup-api.netode.xyz",
	"backup-api-2.lumensys.vip",
}

// ActiveRttSession measures live round-trip latency strictly through the active VPN TUN
// using platform.BindCurrent(fd).
type ActiveRttSession struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	ran      bool
	platform ProbePlatform
}

func NewActiveRttSession(platform ProbePlatform) (*ActiveRttSession, error) {
	if platform == nil {
		return nil, fetch.ErrPolicy
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &ActiveRttSession{
		ctx:      ctx,
		cancel:   cancel,
		platform: platform,
	}, nil
}

func (s *ActiveRttSession) Cancel() {
	s.cancel()
}

// Run returns measured RTT in milliseconds (>= 1) or -1 on error/cancellation.
func (s *ActiveRttSession) Run() int64 {
	s.mu.Lock()
	if s.ran {
		s.mu.Unlock()
		return -1
	}
	s.ran = true
	s.mu.Unlock()
	defer s.Cancel()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.platform.Certificates())) {
		return -1
	}
	ctx, stop := context.WithTimeout(s.ctx, activeRttTotalTimeout)
	defer stop()

	return measureActiveTunnelRTTWithDialer(ctx, activeRttHosts, roots, func(host string) func(context.Context, string, string) (net.Conn, error) {
		return func(dialCtx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != host+":443" {
				return nil, fetch.ErrPolicy
			}
			d := net.Dialer{
				ControlContext: func(_ context.Context, _, _ string, raw syscall.RawConn) error {
					var bindErr error
					if err := raw.Control(func(fd uintptr) {
						bindErr = s.platform.BindCurrent(int32(fd))
					}); err != nil {
						return err
					}
					return bindErr
				},
			}
			return d.DialContext(dialCtx, "tcp", address)
		}
	})
}

// MeasureActiveTunnelRTT runs a single live RTT measurement bound strictly to the active VPN TUN.
// Returns RTT in milliseconds (>= 1) or -1 on failure.
func MeasureActiveTunnelRTT(platform ProbePlatform) int64 {
	session, err := NewActiveRttSession(platform)
	if err != nil {
		return -1
	}
	return session.Run()
}

func measureActiveTunnelRTTWithDialer(
	ctx context.Context,
	hosts []string,
	roots *x509.CertPool,
	dialForHost func(host string) func(context.Context, string, string) (net.Conn, error),
) int64 {
	if len(hosts) == 0 || roots == nil || dialForHost == nil {
		return -1
	}
	for idx, host := range hosts {
		if ctx.Err() != nil {
			break
		}
		hostCtx := ctx
		var cancel context.CancelFunc
		if idx < len(hosts)-1 {
			hostCtx, cancel = context.WithTimeout(ctx, activeRttPrimaryTimeout)
		}
		transport := &http.Transport{
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16 * 1024,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			DialContext:            dialForHost(host),
		}
		ok, rtt := executeLightProbeRequest(hostCtx, transport, "https://"+host+fetch.ProbePath)
		transport.CloseIdleConnections()
		if cancel != nil {
			cancel()
		}
		if ok && ctx.Err() == nil {
			ms := rtt.Milliseconds()
			if ms < 1 {
				ms = 1
			}
			return ms
		}
	}
	return -1
}

// ErrActiveRttUnavailable is retained for explicit error typing in tests if needed.
var ErrActiveRttUnavailable = errors.New("ACTIVE_RTT_UNAVAILABLE")
