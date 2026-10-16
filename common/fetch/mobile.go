package fetch

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Private worker input. IPC supplies only an operation; the session owner supplies
// secrets and a durable idempotency key. No URL, headers or redirect are accepted.
type MobileRequest struct {
	Operation    string `json:"operation"`
	Access       string `json:"access"`
	Refresh      string `json:"refresh"`
	Grant        string `json:"grant"`
	Subscription string `json:"subscription_id"`
	Idempotency  string `json:"idempotency_key"`
	Email        string `json:"email,omitempty"`
	Password     string `json:"password,omitempty"`
}
type MobileProof func(method, target, access, nonce string) (string, error)

func mobileSecret(s string) bool {
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil && len(s) == 43 && len(b) == 32
}
func mobileOperationKey(s string) bool {
	if len(s) < 16 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func ParseMobile(raw []byte) (MobileRequest, error) {
	var r MobileRequest
	if len(raw) > 16384 || envelope.DecodeStrict(raw, &r) != nil {
		return r, ErrPolicy
	}
	fields := []string{"operation", "access", "refresh", "grant", "subscription_id", "idempotency_key"}
	if r.Operation == "staging_login" || r.Operation == "password_login" {
		fields = append(fields, "email", "password")
	}
	if envelope.ExactMembers(raw, fields...) != nil {
		return r, ErrPolicy
	}
	for _, s := range []string{r.Access, r.Refresh, r.Grant, r.Subscription, r.Idempotency} {
		if len(s) > 4096 {
			return r, ErrPolicy
		}
		for _, c := range s {
			if c < 33 || c > 126 {
				return r, ErrPolicy
			}
		}
	}
	switch r.Operation {
	case "staging_login", "password_login":
		minimum := 8
		if r.Operation == "staging_login" {
			minimum = 12
			if !strings.HasSuffix(r.Email, ".invalid") {
				return r, ErrPolicy
			}
		}
		parts := strings.Split(r.Email, "@")
		if r.Email != strings.ToLower(strings.TrimSpace(r.Email)) || !utf8.ValidString(r.Email) || len(r.Email) > 255 || len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") || strings.ContainsAny(r.Email, " \r\n\t") || len(r.Password) < minimum || len(r.Password) > 1024 || !utf8.ValidString(r.Password) || !identifier(r.Subscription) || !mobileOperationKey(r.Idempotency) || r.Access != "" || r.Refresh != "" || r.Grant != "" {
			return r, ErrPolicy
		}
		if r.Operation == "password_login" {
			if len(r.Subscription) > 19 || r.Subscription[0] == '0' {
				return r, ErrPolicy
			}
			if id, e := strconv.ParseInt(r.Subscription, 10, 64); e != nil || id <= 0 {
				return r, ErrPolicy
			}
		}
	case "lab_login":
		if !mobileSecret(r.Grant) || !identifier(r.Subscription) || !mobileOperationKey(r.Idempotency) || r.Access != "" || r.Refresh != "" {
			return r, ErrPolicy
		}
	case "refresh":
		if !mobileSecret(r.Refresh) || !mobileOperationKey(r.Idempotency) || r.Access != "" || r.Grant != "" || r.Subscription != "" {
			return r, ErrPolicy
		}
	case "profile", "logout":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" || r.Idempotency != "" {
			return r, ErrPolicy
		}
	default:
		return r, ErrPolicy
	}
	return r, nil
}

// TLS names and pins are already threshold-root authorized by PrepareFetch.
// This additional realm check keeps real credentials away from old fixtures.
func ValidateMobileRealm(realm, operation string, edges []Edge) error {
	if realm != "lab" && realm != "staging" && realm != "production" {
		return ErrPolicy
	}
	loginRealm := map[string]string{"lab_login": "lab", "staging_login": "staging", "password_login": "production"}
	if expected, ok := loginRealm[operation]; ok && expected != realm {
		return ErrPolicy
	}
	for _, edge := range edges {
		if edge.Validate() != nil {
			return ErrPolicy
		}
		if realm == "staging" && edge.ServerName != "staging-api.netode.test" && edge.ServerName != "backup-staging-api.netode.test" {
			return ErrPolicy
		}
		if realm == "production" && (strings.HasSuffix(edge.ServerName, ".test") || strings.HasSuffix(edge.ServerName, ".invalid")) {
			return ErrPolicy
		}
	}
	return nil
}

// RunMobile retries only the typed lab login/refresh with the SAME persisted key,
// or a resource read. Every attempt/nonce challenge gets a NEW device proof.
func (c Client) RunMobile(ctx context.Context, r MobileRequest, sign MobileProof) Result {
	result := Result{Code: "FETCH_POLICY_REJECTED", Attempts: []Attempt{}}
	raw, _ := json.Marshal(r)
	defer clear(raw)
	direct := c.MobileRealm == "production" && c.DirectDial != nil
	if _, e := ParseMobile(raw); e != nil || sign == nil || (!direct && len(c.Nodes) == 0) || (len(c.Nodes) > 0 && c.Dial == nil) || c.Roots == nil || c.Validate == nil || len(c.Nodes) > 3 || len(c.Edges) < 1 || len(c.Edges) > 8 {
		return result
	}
	for _, n := range c.Nodes {
		if _, e := n.Compose(); e != nil {
			return result
		}
	}
	for _, e := range c.Edges {
		if e.Validate() != nil || r.Operation == "staging_login" && e.ServerName != "staging-api.netode.test" && e.ServerName != "backup-staging-api.netode.test" {
			return result
		}
	}
	if c.MobileRealm != "" {
		if ValidateMobileRealm(c.MobileRealm, r.Operation, c.Edges) != nil {
			return result
		}
	} else if r.Operation == "password_login" {
		return result // Production requires an explicitly selected realm.
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	result.Code = "FETCH_UNAVAILABLE"
	count := 0
	nodes := append([]profile.Endpoint(nil), c.Nodes...)
	if direct {
		// An internal empty endpoint represents direct HTTPS, never a supplied VPN node.
		nodes = append([]profile.Endpoint{{}}, nodes...)
	}
	for _, node := range nodes {
		for ai := 0; ai < 4; ai++ {
			for _, edge := range c.Edges {
				if ai >= len(edge.Addresses) {
					continue
				}
				nonce := ""
				for challenge := 0; challenge < 2; challenge++ {
					if count >= 12 {
						return result
					}
					count++
					if ctx.Err() != nil {
						result.Code = contextCode(ctx)
						return result
					}
					attempt, stop := context.WithTimeout(ctx, 4*time.Second)
					body, status, retry, next, code := c.mobileAttempt(attempt, r, sign, nonce, node, edge, edge.Addresses[ai])
					stop()
					if ctx.Err() != nil {
						clear(body)
						result.Code = contextCode(ctx)
						return result
					}
					if code == "OK" && c.Validate(body, node) != nil {
						clear(body)
						code = "FETCH_RESPONSE_REJECTED"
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
						result.HTTPStatus = status
						result.NodeID = node.ID
						result.EdgeID = edge.ID
						return result
					}
					clear(body)
					if code == "DPOP_NONCE_REQUIRED" && challenge == 0 {
						nonce = next
						continue
					}
					if status == 400 || status == 401 || status == 403 || status == 409 || status == 429 || code == "DEVICE_PROOF_FAILED" {
						result.Code = code
						result.HTTPStatus = status
						result.RetryAfter = retry
						return result
					}
					break
				}
			}
		}
	}
	return result
}
func (c Client) mobileAttempt(ctx context.Context, r MobileRequest, sign MobileProof, nonce string, node profile.Endpoint, edge Edge, ip string) ([]byte, int, int, string, string) {
	path := map[string]string{"lab_login": "/api/m/v1/auth/session", "staging_login": "/api/m/v1/auth/session", "password_login": "/api/m/v1/auth/session", "refresh": "/api/m/v1/auth/refresh", "profile": "/api/m/v1/profile", "logout": "/api/m/v1/auth/logout"}[r.Operation]
	method := http.MethodPost
	var body []byte
	switch r.Operation {
	case "staging_login", "password_login":
		body, _ = json.Marshal(map[string]string{"email": r.Email, "password": r.Password, "subscription_id": r.Subscription})
	case "lab_login":
		body, _ = json.Marshal(map[string]string{"grant": r.Grant, "subscription_id": r.Subscription})
	case "refresh":
		body, _ = json.Marshal(map[string]string{"refresh_token": r.Refresh})
	case "logout":
		body = []byte("{}")
	case "profile":
		method = http.MethodGet
	}
	defer clear(body)
	target := "https://" + edge.ServerName + path
	proof, e := sign(method, target, r.Access, nonce)
	if e != nil || len(proof) > 8192 || len(proof) == 0 {
		return nil, 0, 0, "", "DEVICE_PROOF_FAILED"
	}
	for _, ch := range proof {
		if ch < 33 || ch > 126 {
			return nil, 0, 0, "", "DEVICE_PROOF_FAILED"
		}
	}
	transport := c.transport(ctx, node, edge, ip)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if e != nil {
		return nil, 0, 0, "", "FETCH_POLICY_REJECTED"
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("DPoP", proof)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", r.Idempotency)
	}
	if r.Access != "" {
		req.Header.Set("Authorization", "DPoP "+r.Access)
	}
	res, e := client.Do(req)
	if e != nil {
		if ctx.Err() != nil {
			return nil, 0, 0, "", contextCode(ctx)
		}
		return nil, 0, 0, "", "FETCH_TRANSPORT_FAILED"
	}
	defer res.Body.Close()
	limit := int64(16384)
	if r.Operation == "profile" && res.StatusCode == 200 {
		limit = envelope.MaxEnvelopeBytes
	}
	if res.ContentLength > limit || res.Header.Get("Content-Encoding") != "" && res.Header.Get("Content-Encoding") != "identity" {
		return nil, res.StatusCode, 0, "", "FETCH_SIZE_REJECTED"
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || int64(len(data)) > limit {
		clear(data)
		return nil, res.StatusCode, 0, "", "FETCH_TRANSPORT_FAILED"
	}
	if res.StatusCode == 200 {
		noStore := false
		for _, value := range res.Header.Values("Cache-Control") {
			for _, token := range strings.Split(value, ",") {
				if strings.EqualFold(strings.TrimSpace(token), "no-store") {
					noStore = true
				}
			}
		}
		media, _, mediaError := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if !noStore || mediaError != nil || media != "application/json" || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) > 1 {
			clear(data)
			return nil, 200, 0, "", "FETCH_RESPONSE_REJECTED"
		}
		return data, 200, 0, "", "OK"
	}
	defer clear(data)
	code := "FETCH_HTTP_FAILED"
	retry := 0
	if res.StatusCode == 400 || res.StatusCode == 401 {
		var failure struct {
			V     int    `json:"v"`
			Error string `json:"error"`
		}
		if envelope.DecodeStrict(data, &failure) == nil && envelope.ExactMembers(data, "v", "error") == nil && failure.V == 1 {
			if failure.Error == "use_dpop_nonce" {
				n := res.Header.Get("DPoP-Nonce")
				good := len(res.Header.Values("DPoP-Nonce")) == 1 && len(n) >= 16 && len(n) <= 512
				for _, v := range n {
					if v < 33 || v > 126 {
						good = false
					}
				}
				if good {
					return nil, res.StatusCode, 0, n, "DPOP_NONCE_REQUIRED"
				}
			}
			if failure.Error == "invalid_grant" || failure.Error == "refresh_reuse_detected" {
				return nil, res.StatusCode, 0, "", "SESSION_REAUTH_REQUIRED"
			}
		}
		code = "AUTH_REQUIRED"
	} else if res.StatusCode == 403 {
		code = "ACCESS_DENIED"
	} else if res.StatusCode == 409 {
		code = "SESSION_OPERATION_CONFLICT"
	} else if res.StatusCode == 429 {
		code = "RATE_LIMITED"
		retry = 60
		if seconds, e := strconv.Atoi(res.Header.Get("Retry-After")); e == nil && seconds >= 0 {
			retry = min(seconds, 86400)
		}
	} else if res.StatusCode >= 300 && res.StatusCode < 400 {
		code = "REDIRECT_REJECTED"
	}
	return nil, res.StatusCode, retry, "", code
}
