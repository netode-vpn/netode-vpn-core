package fetch

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const MaxSubscriptionBytes = 512 * 1024

var ErrSubscriptionDownload = errors.New("SUBSCRIPTION_DOWNLOAD_FAILED")

var subscriptionPath = regexp.MustCompile(`^/sub/([A-Za-z0-9_.~-]{1,128}/[A-Za-z0-9_-]{1,256})$`)

// AuthorizeGuestSource binds a request to a previously verified bootstrap.
func (m Manifest) AuthorizeGuestSource(request *MobileRequest) error {
	request.guestToken = m.SubscriptionToken(request.GuestSource)
	if request.guestToken == "" {
		return ErrPolicy
	}
	return nil
}

// SubscriptionToken is meaningful only on a current, verified manifest.
func (m Manifest) SubscriptionToken(input string) string {
	u, err := subscriptionURL(input, false)
	if err != nil || u.Port() != "" && u.Port() != "443" || u.RawQuery != "" || u.ForceQuery ||
		u.RawPath != "" || strings.Contains(input, "#") {
		return ""
	}
	for _, host := range m.SubscriptionHosts {
		if host == strings.ToLower(u.Hostname()) {
			parts := subscriptionPath.FindStringSubmatch(u.Path)
			if len(parts) == 2 && !strings.HasPrefix(parts[1], "./") && !strings.HasPrefix(parts[1], "../") {
				return parts[1]
			}
		}
	}
	return ""
}

func subscriptionURL(input string, allowHTTP bool) (*url.URL, error) {
	if len(input) == 0 || len(input) > 4096 {
		return nil, ErrPolicy
	}
	u, err := url.Parse(input)
	if err != nil || (u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) ||
		u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return nil, ErrPolicy
	}
	host := strings.ToLower(u.Hostname())
	if !publicDNSName(host) && !publicSubscriptionIP(host) {
		return nil, ErrPolicy
	}
	return u, nil
}

var documentationRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
}

func publicSubscriptionIP(host string) bool {
	if !PublicIP(host) {
		return false
	}
	ip := netip.MustParseAddr(host)
	for _, prefix := range documentationRanges {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

type SubscriptionDownload struct {
	Body           []byte
	Title          string
	UpdateInterval string
	UserInfo       string
}

// DownloadSubscription sends no account credentials, uses the platform trust
// store, and dials the public address checked by policy without resolving twice.
func DownloadSubscription(ctx context.Context, source string, allowHTTP bool, protect func(int32) error) (SubscriptionDownload, error) {
	u, err := subscriptionURL(source, allowHTTP)
	if err != nil {
		return SubscriptionDownload{}, err
	}
	transport := &http.Transport{
		DisableKeepAlives: true, MaxResponseHeaderBytes: 16 * 1024,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 8 * time.Second,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, ErrPolicy
			}
			addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(addresses) > 32 {
				return nil, ErrSubscriptionDownload
			}
			dialer := net.Dialer{Timeout: 3 * time.Second}
			if protect != nil {
				dialer.ControlContext = func(ctx context.Context, _, _ string, conn syscall.RawConn) error {
					if err := ctx.Err(); err != nil {
						return err
					}
					var failure error
					if err := conn.Control(func(fd uintptr) { failure = protect(int32(fd)) }); err != nil {
						return err
					}
					return failure
				}
			}
			for _, ip := range addresses {
				if publicSubscriptionIP(ip.String()) {
					conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
					if err == nil {
						return conn, nil
					}
				}
			}
			return nil, ErrSubscriptionDownload
		},
	}
	defer transport.CloseIdleConnections()
	client := http.Client{
		Transport: transport, Timeout: 20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return ErrPolicy
			}
			if _, err := subscriptionURL(req.URL.String(), allowHTTP && u.Scheme == "http"); err != nil ||
				via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return ErrPolicy
			}
			req.Header.Del("Referer")
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return SubscriptionDownload{}, ErrPolicy
	}
	req.Header.Set("User-Agent", "NetodeVPN/1 sing-box/1.13.13")
	res, err := client.Do(req)
	if err != nil {
		return SubscriptionDownload{}, ErrSubscriptionDownload
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength > MaxSubscriptionBytes {
		return SubscriptionDownload{}, ErrSubscriptionDownload
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, MaxSubscriptionBytes+1))
	if err != nil || len(body) == 0 || len(body) > MaxSubscriptionBytes {
		return SubscriptionDownload{}, ErrSubscriptionDownload
	}
	return SubscriptionDownload{body, res.Header.Get("profile-title"), res.Header.Get("profile-update-interval"),
		res.Header.Get("subscription-userinfo")}, nil
}
