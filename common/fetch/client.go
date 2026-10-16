package fetch

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"strconv"
	"time"
)

type Dial func(context.Context, profile.Endpoint, string) (net.Conn, error)
type Attempt struct {
	NodeID string `json:"node_id"`
	EdgeID string `json:"edge_id"`
	Code   string `json:"code"`
}
type Result struct {
	Code              string    `json:"code"`
	Attempts          []Attempt `json:"attempts"`
	NodeID            string    `json:"node_id,omitempty"`
	EdgeID            string    `json:"edge_id,omitempty"`
	HTTPStatus        int       `json:"http_status,omitempty"`
	RetryAfter        int       `json:"retry_after_seconds"`
	Body              []byte    `json:"body,omitempty"` // private worker only, never sent as a job-status reply
	EgressMatchesNode bool      `json:"egress_matches_node,omitempty"`
}
type Client struct {
	MobileRealm string // Explicit session-owner policy; never inferred from response tokens.
	Dial        Dial
	// DirectDial is available only to the explicitly selected production mobile realm.
	// Its targets still come exclusively from the root-authorized API manifest.
	DirectDial func(context.Context, string) (net.Conn, error)
	Roots      *x509.CertPool
	Nodes      []profile.Endpoint
	Edges      []Edge
	Validate   func([]byte, profile.Endpoint) error
}

// Sequential, bounded failover for reads only. No refresh or payment retries.
func (c Client) Run(ctx context.Context, p Params) Result {
	result := Result{Code: "FETCH_UNAVAILABLE", Attempts: []Attempt{}}
	raw := []byte(`{"operation":` + strconv.Quote(p.Operation) + `,"bearer":` + strconv.Quote(p.Bearer) + `}`)
	defer clear(raw)
	if _, err := ParseParams(raw); err != nil || c.Dial == nil || c.Roots == nil || len(c.Nodes) < 1 || len(c.Nodes) > 3 || len(c.Edges) < 1 || len(c.Edges) > 8 || c.Validate == nil {
		result.Code = "FETCH_POLICY_REJECTED"
		return result
	}
	for _, node := range c.Nodes {
		if _, err := node.Compose(); err != nil {
			result.Code = "FETCH_POLICY_REJECTED"
			return result
		}
	}
	for _, edge := range c.Edges {
		if edge.Validate() != nil {
			result.Code = "FETCH_POLICY_REJECTED"
			return result
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	path := map[string]string{"health": "/api/m/v1/health", "profile": "/api/m/v1/profile", "lab_trace": "/cdn-cgi/trace"}[p.Operation]
	// Limit the number of wire attempts as well as wall time.
	count := 0
	for _, node := range c.Nodes {
		for addressIndex := 0; addressIndex < 4; addressIndex++ {
			for _, edge := range c.Edges {
				if addressIndex >= len(edge.Addresses) {
					continue
				}
				address := edge.Addresses[addressIndex]
				if count >= 12 {
					return result
				}
				count++
				if ctx.Err() != nil {
					result.Code = contextCode(ctx)
					return result
				}
				attemptCtx, stop := context.WithTimeout(ctx, 4*time.Second)
				body, status, retry, code := c.attempt(attemptCtx, p, path, node, edge, address)
				stop()
				if ctx.Err() != nil {
					clear(body)
					result.Code = contextCode(ctx)
					return result
				}
				if code == "OK" {
					if c.Validate(body, node) != nil {
						code = "FETCH_RESPONSE_REJECTED"
						clear(body)
					}
				}
				if ctx.Err() != nil {
					clear(body)
					result.Code = contextCode(ctx)
					return result
				}
				result.Attempts = append(result.Attempts, Attempt{node.ID, edge.ID, code})
				if code == "OK" {
					result.Code = code
					result.Body = body
					result.NodeID = node.ID
					result.EdgeID = edge.ID
					result.HTTPStatus = status
					return result
				}
				if status == 401 || status == 403 || status == 429 {
					result.Code = code
					result.HTTPStatus = status
					result.RetryAfter = retry
					return result
				}
			}
		}
	}
	return result
}
func contextCode(ctx context.Context) string {
	if ctx.Err() == context.Canceled {
		return "FETCH_CANCELLED"
	}
	return "FETCH_DEADLINE"
}
func (c Client) transport(ctx context.Context, node profile.Endpoint, edge Edge, ip string) *http.Transport {
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 * 1024,
		ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, ErrPolicy },
	}
	transport.DialTLSContext = func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != net.JoinHostPort(edge.ServerName, "443") {
			return nil, ErrPolicy
		}
		var conn net.Conn
		var err error
		if node.ID == "" && c.MobileRealm == "production" && c.DirectDial != nil {
			conn, err = c.DirectDial(ctx, net.JoinHostPort(ip, "443"))
		} else if c.Dial != nil {
			conn, err = c.Dial(ctx, node, net.JoinHostPort(ip, "443"))
		} else {
			return nil, ErrPolicy
		}
		if err != nil {
			return nil, err
		}
		context.AfterFunc(ctx, func() { _ = conn.Close() })
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		secure := tls.Client(conn, &tls.Config{ServerName: edge.ServerName, RootCAs: c.Roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
				return ErrPolicy
			}
			sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			for _, pin := range edge.Pins {
				expected, _ := base64.RawURLEncoding.Strict().DecodeString(pin)
				if subtle.ConstantTimeCompare(sum[:], expected) == 1 {
					return nil
				}
			}
			return ErrPolicy
		}})
		if err = secure.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return secure, nil
	}
	return transport
}
func (c Client) attempt(ctx context.Context, p Params, path string, node profile.Endpoint, edge Edge, ip string) ([]byte, int, int, string) {
	transport := c.transport(ctx, node, edge, ip)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+edge.ServerName+path, nil)
	if err != nil {
		return nil, 0, 0, "FETCH_POLICY_REJECTED"
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	if p.Operation == "profile" {
		req.Header.Set("Authorization", "Bearer "+p.Bearer)
	}
	response, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, 0, contextCode(ctx)
		}
		return nil, 0, 0, "FETCH_TRANSPORT_FAILED"
	}
	defer response.Body.Close()
	status := response.StatusCode
	if status != 200 {
		code := "FETCH_HTTP_FAILED"
		switch {
		case status == 401:
			code = "AUTH_REQUIRED"
		case status == 403:
			code = "ACCESS_DENIED"
		case status == 429:
			code = "RATE_LIMITED"
		case status >= 300 && status < 400:
			code = "REDIRECT_REJECTED"
		}
		retry := 0
		if status == 429 {
			retry = 60
			value := response.Header.Get("Retry-After")
			if seconds, e := strconv.Atoi(value); e == nil && seconds >= 0 {
				retry = min(seconds, 86400)
			} else if when, e := http.ParseTime(value); e == nil {
				retry = min(max(int(time.Until(when).Seconds())+1, 0), 86400)
			}
			// No retry is performed here, even if the header is absent or invalid.
		}
		return nil, status, retry, code
	}
	limit := int64(envelope.MaxEnvelopeBytes)
	if p.Operation != "profile" {
		limit = 4096
	}
	if response.Header.Get("Content-Encoding") != "" && response.Header.Get("Content-Encoding") != "identity" || response.ContentLength > limit {
		return nil, status, 0, "FETCH_SIZE_REJECTED"
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		clear(body)
		return nil, status, 0, "FETCH_TRANSPORT_FAILED"
	}
	if int64(len(body)) > limit {
		clear(body)
		return nil, status, 0, "FETCH_SIZE_REJECTED"
	}
	return body, status, 0, "OK"
}
