package fetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"strconv"
	"sync/atomic"
	"time"
)

type Dial func(context.Context, profile.Endpoint, string) (net.Conn, error)
type Attempt struct {
	NodeID     string              `json:"node_id"`
	EdgeID     string              `json:"edge_id"`
	Code       string              `json:"code"`
	Diagnostic *TransferDiagnostic `json:"diagnostic,omitempty"`
}

// Fixed labels and bounded counters only; never error text, targets or response data.
type TransferDiagnostic struct {
	Stage         string `json:"stage"`
	Failure       string `json:"failure"`
	HTTPStatus    int    `json:"http_status"`
	BytesReceived int    `json:"bytes_received"`
}

const (
	stageDial int32 = iota
	stageTLS
	stageHeaders
	stageBody
	stageHTTPStatus
	stageResponsePolicy
	stageComplete
)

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

// Sequential bounded failover for reads and explicitly idempotent public writes.
func (c Client) Run(ctx context.Context, p Params) Result {
	result := Result{Code: "FETCH_UNAVAILABLE", Attempts: []Attempt{}}
	if p.Operation == "app_update_apk" {
		result.Code = "FETCH_POLICY_REJECTED"
		return result
	}
	raw, err := json.Marshal(p)
	defer clear(raw)
	direct := p.UsesPublicTransport() && c.MobileRealm == "production" && c.DirectDial != nil
	if _, parseErr := ParseParams(raw); err != nil || parseErr != nil || (p.UsesPublicTransport() && !direct) || (len(c.Nodes) > 0 && c.Dial == nil) || c.Roots == nil || (!direct && len(c.Nodes) < 1) || len(c.Nodes) > 3 || len(c.Edges) < 1 || len(c.Edges) > 8 || c.Validate == nil {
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
	if direct && ValidateMobileRealm("production", "api_health", c.Edges) != nil {
		result.Code = "FETCH_POLICY_REJECTED"
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// An anonymous profile denial is supported by deployed API versions. It proves
	// protocol reachability only, never account access or database readiness.
	path := map[string]string{"health": "/api/m/v1/health", "api_health": "/api/m/v1/profile", "profile": "/api/m/v1/profile", "lab_trace": "/cdn-cgi/trace"}[p.Operation]
	if p.Operation == "registration_caps" {
		path = "/api/m/v1/registration/capabilities"
	}
	if p.Operation == "app_update_manifest" {
		path = "/api/m/v1/app/updates"
	}
	if p.Operation == "app_update_policy" {
		path = "/api/m/v1/app/update-policy"
	}
	if writePath := p.publicWritePath(); writePath != "" {
		path = writePath
	}
	// Limit the number of wire attempts as well as wall time.
	count := 0
	nodes := append([]profile.Endpoint(nil), c.Nodes...)
	if direct {
		nodes = append([]profile.Endpoint{{}}, nodes...)
	}
	for _, node := range nodes {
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
				attemptCtx, stop := context.WithTimeout(ctx, 8*time.Second)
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
				result.Attempts = append(result.Attempts, Attempt{NodeID: node.ID, EdgeID: edge.ID, Code: code})
				if code == "OK" {
					result.Code = code
					result.Body = body
					result.NodeID = node.ID
					result.EdgeID = edge.ID
					result.HTTPStatus = status
					return result
				}
				if (p.Operation != "api_health" && (status == 401 || status == 403)) || status == 429 ||
					(p.publicWritePath() != "" && (status == 400 || status == 409)) {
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
	return c.transportTracked(ctx, node, edge, ip, nil)
}
func (c Client) transportTracked(ctx context.Context, node profile.Endpoint, edge Edge, ip string, stage *atomic.Int32) *http.Transport {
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
		if stage != nil {
			stage.Store(stageTLS)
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
		if stage != nil {
			stage.Store(stageHeaders)
		}
		return secure, nil
	}
	return transport
}
func (c Client) attempt(ctx context.Context, p Params, path string, node profile.Endpoint, edge Edge, ip string) ([]byte, int, int, string) {
	return c.attemptTracked(ctx, p, path, node, edge, ip, nil)
}
func (c Client) attemptTracked(ctx context.Context, p Params, path string, node profile.Endpoint, edge Edge, ip string, diagnostic *TransferDiagnostic) ([]byte, int, int, string) {
	return c.attemptWithRange(ctx, p, path, node, edge, ip, diagnostic, "")
}
func (c Client) attemptWithRange(ctx context.Context, p Params, path string, node profile.Endpoint, edge Edge, ip string, diagnostic *TransferDiagnostic, rangeHeader string) ([]byte, int, int, string) {
	var stage atomic.Int32
	httpStatus, received := 0, 0
	var transportFailure error
	defer func() {
		if diagnostic != nil {
			diagnostic.Stage = [...]string{"DIAL", "TLS", "HEADERS", "BODY", "HTTP_STATUS", "RESPONSE_POLICY", "COMPLETE"}[stage.Load()]
			diagnostic.HTTPStatus = httpStatus
			diagnostic.BytesReceived = received
			diagnostic.Failure = transferFailure(transportFailure)
		}
	}()
	transport := c.transportTracked(ctx, node, edge, ip, &stage)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	method := http.MethodGet
	var bodyReader io.Reader
	if p.Operation == "diagnostic_report" {
		method = http.MethodPost
		bodyReader = bytes.NewReader(p.Report)
	} else if p.Operation == "anonymous_support" {
		method = http.MethodPost
		bodyReader = bytes.NewReader(p.Ticket)
	} else if p.Operation == "reachability_telemetry" {
		method = http.MethodPost
		bodyReader = bytes.NewReader(p.Telemetry)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+edge.ServerName+path, bodyReader)
	if err != nil {
		return nil, 0, 0, "FETCH_POLICY_REJECTED"
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	if rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}
	if p.publicWritePath() != "" {
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json")
		if p.Idempotency != "" {
			req.Header.Set("Idempotency-Key", p.Idempotency)
		}
	}
	// Strictly ZERO Authorization / DPoP headers on reachability_telemetry (D23).
	if p.Operation == "profile" {
		req.Header.Set("Authorization", "Bearer "+p.Bearer)
	}
	response, err := client.Do(req)
	if err != nil {
		transportFailure = err
		if ctx.Err() != nil {
			return nil, 0, 0, contextCode(ctx)
		}
		return nil, 0, 0, "FETCH_TRANSPORT_FAILED"
	}
	defer response.Body.Close()
	status := response.StatusCode
	httpStatus = status
	statusOK := (p.Operation == "api_health" && status == http.StatusUnauthorized) ||
		(p.Operation != "api_health" && (status == http.StatusOK || (rangeHeader != "" && status == http.StatusPartialContent)))
	if !statusOK {
		stage.Store(stageHTTPStatus)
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
	if p.UsesPublicTransport() {
		media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			return nil, status, 0, "FETCH_RESPONSE_REJECTED"
		}
	}
	limit := int64(envelope.MaxEnvelopeBytes)
	if p.Operation != "profile" && p.Operation != "metadata" && p.Operation != "app_update_manifest" && p.Operation != "app_update_policy" {
		limit = 4096
	}
	if p.Operation == "server_probe" {
		if rangeHeader != "" && status == http.StatusPartialContent {
			limit = ProbeLightSize
		} else {
			limit = ProbeSize
		}
	}
	if response.Header.Get("Content-Encoding") != "" && response.Header.Get("Content-Encoding") != "identity" || response.ContentLength > limit {
		stage.Store(stageResponsePolicy)
		return nil, status, 0, "FETCH_SIZE_REJECTED"
	}
	stage.Store(stageBody)
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	received = len(body)
	if err != nil {
		transportFailure = err
		clear(body)
		if ctx.Err() != nil {
			return nil, status, 0, contextCode(ctx)
		}
		return nil, status, 0, "FETCH_TRANSPORT_FAILED"
	}
	if int64(len(body)) > limit {
		clear(body)
		stage.Store(stageResponsePolicy)
		return nil, status, 0, "FETCH_SIZE_REJECTED"
	}
	stage.Store(stageComplete)
	return body, status, 0, "OK"
}
