package fetch_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
)

func TestAccountClosureUsesDedicatedAuthenticatedRoutes(t *testing.T) {
	key := strings.Repeat("A", 43)
	word := "ЗАКРЫТЬ"
	accepted := `{"v":1,"status":"pending","request_id":"fd652998-bcd6-4ed3-8164-15c31b805a74"}`
	cases := []struct {
		request fetch.MobileRequest
		path    string
		fields  map[string]string
		status  int
		reply   string
		verify  func([]byte) error
	}{
		{fetch.MobileRequest{Operation: "account_close_password", CurrentPassword: "test-password", Confirmation: word},
			"/api/m/v1/account/close", map[string]string{"current_password": "test-password", "confirmation": word},
			202, accepted, fetch.ValidateAccountClosure},
		{fetch.MobileRequest{Operation: "account_close_google", Idempotency: key, GoogleIDToken: "YQ.Yg.Yw", Confirmation: word},
			"/api/m/v1/account/close", map[string]string{"id_token": "YQ.Yg.Yw", "confirmation": word},
			202, accepted, fetch.ValidateAccountClosure},
		{fetch.MobileRequest{Operation: "account_close_tg_start", Idempotency: key, CodeChallenge: key, DeviceName: "Android"},
			"/api/m/v1/account/close/telegram/start", map[string]string{"code_challenge": key, "device_name": "Android"},
			200, `{"v":1,"request_id":"` + key + `","bot_url":"https://t.me/NetodeTestBot?start=appauth_` + key +
				`","display_code":"123456","expires_in":300,"interval":3}`, fetch.ValidateTelegramStart},
		{fetch.MobileRequest{Operation: "account_close_tg_poll", RequestID: key, CodeVerifier: key},
			"/api/m/v1/account/close/telegram/poll", map[string]string{"request_id": key, "code_verifier": key},
			200, `{"v":1,"status":"approved"}`, fetch.ValidateAccountClosurePoll},
		{fetch.MobileRequest{Operation: "account_close_telegram", RequestID: key, CodeVerifier: key, Confirmation: word},
			"/api/m/v1/account/close", map[string]string{"request_id": key, "code_verifier": key, "confirmation": word},
			202, accepted, fetch.ValidateAccountClosure},
	}
	for _, tc := range cases {
		t.Run(tc.request.Operation, func(t *testing.T) {
			req := tc.request
			req.Access = "test-account-access"
			s, ca, pin := server(t, "api.example", func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != tc.path || r.Header.Get("DPoP") != "test-proof" ||
					r.Header.Get("Authorization") != "DPoP "+req.Access || r.Header.Get("Idempotency-Key") != req.Idempotency {
					t.Error("unexpected closure request metadata")
				}
				var fields map[string]string
				if err := json.NewDecoder(r.Body).Decode(&fields); err != nil || !reflect.DeepEqual(fields, tc.fields) {
					t.Error("unexpected closure request data")
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.reply))
			})
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			client := fetch.Client{MobileRealm: "production", Roots: roots,
				Edges:    []fetch.Edge{{ID: "primary", ServerName: "api.example", Addresses: []string{"93.184.216.34"}, Pins: []string{pin}}},
				Validate: func(body []byte, _ profile.Endpoint) error { return tc.verify(body) },
				DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
				}}
			sign := func(string, string, string, string) (string, error) { return "test-proof", nil }
			if reply := client.RunMobile(context.Background(), req, sign); reply.Code != "OK" || reply.HTTPStatus != tc.status {
				t.Fatalf("unexpected closure outcome: %s %d", reply.Code, reply.HTTPStatus)
			}
			if fetch.ValidateMobileRealm("staging", req.Operation, nil) == nil {
				t.Fatal("fixture realm accepted for account closure")
			}
			req.Access = ""
			raw, _ := json.Marshal(req)
			if _, err := fetch.ParseMobile(raw); err == nil {
				t.Fatal("account closure accepted without DPoP access")
			}
		})
	}
	if fetch.ValidateAccountClosure([]byte(`{"v":1,"status":"approved"}`)) == nil ||
		fetch.ValidateAccountClosurePoll([]byte(accepted)) == nil {
		t.Fatal("poll and admission responses must remain distinct")
	}
}
