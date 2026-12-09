package fetch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"netode.local/netcore/common/profile"
)

func startPinnedTestEdge(t *testing.T, handler http.HandlerFunc) (Client, func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "api.netode.example"},
		DNSNames:              []string{"api.netode.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pinSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	pin := base64.RawURLEncoding.EncodeToString(pinSum[:])

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()

	roots := x509.NewCertPool()
	roots.AddCert(cert)
	client := Client{
		MobileRealm: "production",
		Roots:       roots,
		Edges: []Edge{{
			ID:         "edge-1",
			ServerName: "api.netode.example",
			Addresses:  []string{"192.0.2.50"},
			Pins:       []string{pin},
		}},
		DirectDial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		},
	}
	return client, func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func TestV1MobileOperationsWireAndValidators(t *testing.T) {
	const (
		acct   = "42"
		thumb  = "thumb-jkt-12345"
		idem   = "11111111-2222-4333-8444-555555555555"
		catRev = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	)

	var seenMethod, seenPath, seenAuth, seenDPoP, seenIdem, seenEng, seenCaps string
	var seenBody []byte
	var replyBody string

	client, cleanup := startPinnedTestEdge(t, func(w http.ResponseWriter, r *http.Request) {
		seenMethod = r.Method
		seenPath = r.URL.Path
		seenAuth = r.Header.Get("Authorization")
		seenDPoP = r.Header.Get("DPoP")
		seenIdem = r.Header.Get("Idempotency-Key")
		seenEng = r.Header.Get("X-Netode-Engine")
		seenCaps = r.Header.Get("X-Netode-Engine-Caps")
		seenBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(replyBody))
	})
	defer cleanup()

	sign := func(method, target, access, nonce string) (string, error) { return "dpop-proof-token", nil }

	cases := []struct {
		name       string
		req        MobileRequest
		wantMethod string
		wantPath   string
		wantNoAuth bool
		reply      string
		validate   func([]byte) error
		checkBody  func(*testing.T, []byte)
	}{
		{
			name:       "transactions",
			req:        MobileRequest{Operation: "transactions", Access: "acc-tok"},
			wantMethod: "GET", wantPath: TransactionsPath,
			reply:    `{"v":1,"account_scope":"42","device_key_thumbprint":"thumb-jkt-12345","observed_at":1800000000,"balance_eur_cents":420,"preferred_currency":"RUB","transactions":[{"id":"pay_1","kind":"payment","plan_id":"vpn_1m","title":"VPN","amount_minor":-500,"currency":"EUR","amount_eur_cents":-500,"provider":"balance","status":"paid","payment_reference":"REF1","created_at":1800000000}],"truncated":false}`,
			validate: func(b []byte) error { return ValidateTransactions(b, acct, thumb) },
		},
		{
			name:       "balance_pay_null_sub",
			req:        MobileRequest{Operation: "balance_pay", Access: "acc-tok", Plan: "vpn_1m", CatalogRevision: catRev, Idempotency: idem},
			wantMethod: "POST", wantPath: BalancePayPath,
			reply:    `{"v":1,"account_scope":"42","device_key_thumbprint":"thumb-jkt-12345","payment_id":"101","subscription_id":"65","plan_id":"vpn_1m","amount_eur_cents":500,"new_balance_eur_cents":120,"payment_status":"paid","activation_status":"active","paid_until":1802592000}`,
			validate: func(b []byte) error { return ValidateBalancePay(b, acct, thumb) },
			checkBody: func(t *testing.T, b []byte) {
				if !strings.Contains(string(b), `"subscription_id":null`) {
					t.Fatalf("expected subscription_id:null in body, got %s", string(b))
				}
			},
		},
		{
			name:       "balance_topup_link",
			req:        MobileRequest{Operation: "balance_topup_link", Access: "acc-tok", AmountMinor: 500, Currency: "EUR", PaymentMethod: "crypto", Idempotency: idem},
			wantMethod: "POST", wantPath: BalanceTopupLinkPath,
			reply:    `{"v":1,"account_scope":"42","device_key_thumbprint":"thumb-jkt-12345","checkout_id":"topup_1","url":"https://vpn.netode.xyz/mobile-checkout/1","expires_at":1800000900,"amount_minor":500,"currency":"EUR","estimated_eur_cents":500}`,
			validate: func(b []byte) error { return ValidateBalanceTopupLink(b, acct, thumb) },
		},
		{
			name:       "billing_upgrade",
			req:        MobileRequest{Operation: "billing_upgrade", Access: "acc-tok", Subscription: "65", Plan: "vpn_3m", Idempotency: idem},
			wantMethod: "POST", wantPath: BillingUpgradePath,
			reply:    `{"v":1,"account_scope":"42","device_key_thumbprint":"thumb-jkt-12345","subscription_id":"65","plan_id":"vpn_3m","activation_status":"activation_pending","paid_until":1807776000}`,
			validate: func(b []byte) error { return ValidateBillingUpgrade(b, acct, thumb) },
		},
		{
			name:       "referral_info",
			req:        MobileRequest{Operation: "referral_info", Access: "acc-tok"},
			wantMethod: "GET", wantPath: ReferralInfoPath,
			reply:    `{"v":1,"account_scope":"42","device_key_thumbprint":"thumb-jkt-12345","observed_at":1800000000,"referral_code":"k7q2m4ab","referral_link":"https://t.me/netode_bot?start=ref_k7q2m4ab","web_referral_link":"https://vpn.netode.xyz/register?ref=k7q2m4ab","referral_percent":10,"total_referrals":14,"converted_referrals":6,"earned_eur_cents":1850}`,
			validate: func(b []byte) error { return ValidateReferralInfo(b, acct, thumb) },
		},
		{
			name:       "referral_list",
			req:        MobileRequest{Operation: "referral_list", Access: "acc-tok"},
			wantMethod: "GET", wantPath: ReferralListPath,
			reply:    `{"v":1,"account_scope":"42","device_key_thumbprint":"thumb-jkt-12345","observed_at":1800000000,"referrals":[{"label":"User ••42","registered_at":1790000000,"has_paid":true,"earned_eur_cents":60}],"truncated":false}`,
			validate: func(b []byte) error { return ValidateReferralList(b, acct, thumb) },
		},
		{
			name:       "account_settings",
			req:        MobileRequest{Operation: "account_settings", Access: "acc-tok", Currency: "RUB"},
			wantMethod: "PATCH", wantPath: AccountSettingsPath,
			reply:    `{"v":1,"account_scope":"42","device_key_thumbprint":"thumb-jkt-12345","preferred_currency":"RUB"}`,
			validate: func(b []byte) error { return ValidateAccountSettings(b, acct, thumb) },
			checkBody: func(t *testing.T, b []byte) {
				if !strings.Contains(string(b), `"preferred_currency":"RUB"`) {
					t.Fatalf("unexpected account_settings body: %s", string(b))
				}
			},
		},
		{
			name:       "reset_subscription_link",
			req:        MobileRequest{Operation: "reset_subscription_link", Access: "acc-tok", Subscription: "65", Confirm: true, Idempotency: idem},
			wantMethod: "POST", wantPath: "/api/m/v1/account/subscriptions/65/reset-link",
			reply:    `{"v":1,"account_scope":"42","device_key_thumbprint":"thumb-jkt-12345","subscription_id":"65","reset_status":"completed","profile_refresh_required":true,"revoked_guest_sessions":1}`,
			validate: func(b []byte) error { return ValidateResetSubscriptionLink(b, acct, thumb, "65") },
		},
		{
			name:       "consultant_chat_anonymous",
			req:        MobileRequest{Operation: "consultant_chat", SessionID: "mob_12345678", Message: "Hello", Lang: "en"},
			wantMethod: "POST", wantPath: ConsultantChatPath, wantNoAuth: true,
			reply:    `{"v":1,"reply":"Hi there!","escalate":false,"blocked":false}`,
			validate: ValidateConsultantChat,
		},
		{
			name:       "profile_with_engine_headers",
			req:        MobileRequest{Operation: "profile", Access: "acc-tok", EngineName: "xray", EngineCaps: "vless-reality-tcp,vless-reality-xhttp,hysteria2-salamander"},
			wantMethod: "GET", wantPath: "/api/m/v1/profile",
			reply:    `{"v":1}`,
			validate: func([]byte) error { return nil },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seenMethod, seenPath, seenAuth, seenDPoP, seenIdem, seenEng, seenCaps = "", "", "", "", "", "", ""
			seenBody = nil
			replyBody = tc.reply
			client.Validate = func(body []byte, _ profile.Endpoint) error { return tc.validate(body) }

			var signer MobileProof = sign
			if tc.wantNoAuth {
				signer = nil
			}
			res := client.RunMobile(context.Background(), tc.req, signer)
			if res.Code != "OK" {
				t.Fatalf("%s failed: code=%s status=%d attempts=%+v", tc.name, res.Code, res.HTTPStatus, res.Attempts)
			}
			if seenMethod != tc.wantMethod || seenPath != tc.wantPath {
				t.Fatalf("%s wire mismatch: got %s %s want %s %s", tc.name, seenMethod, seenPath, tc.wantMethod, tc.wantPath)
			}
			if tc.wantNoAuth {
				if seenAuth != "" || seenDPoP != "" {
					t.Fatalf("%s leaked auth headers: auth=%q dpop=%q", tc.name, seenAuth, seenDPoP)
				}
			} else if seenAuth != "DPoP acc-tok" || seenDPoP != "dpop-proof-token" {
				t.Fatalf("%s missing DPoP headers: auth=%q dpop=%q", tc.name, seenAuth, seenDPoP)
			}
			if tc.req.Idempotency != "" && seenIdem != tc.req.Idempotency {
				t.Fatalf("%s missing Idempotency-Key: got %q want %q", tc.name, seenIdem, tc.req.Idempotency)
			}
			if tc.req.Operation == "profile" {
				if seenEng != "xray" || seenCaps != "vless-reality-tcp,vless-reality-xhttp,hysteria2-salamander" {
					t.Fatalf("missing engine headers on profile: engine=%q caps=%q", seenEng, seenCaps)
				}
			}
			if tc.checkBody != nil {
				tc.checkBody(t, seenBody)
			}
		})
	}
}

func TestAnonymousReachabilityTelemetryZeroAuthHeaders(t *testing.T) {
	var seenAuth, seenDPoP, seenMethod, seenPath string
	client, cleanup := startPinnedTestEdge(t, func(w http.ResponseWriter, r *http.Request) {
		seenMethod = r.Method
		seenPath = r.URL.Path
		seenAuth = r.Header.Get("Authorization")
		seenDPoP = r.Header.Get("DPoP")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"v":1,"accepted":true,"events_stored":1}`))
	})
	defer cleanup()

	telemetry := json.RawMessage(`{"app_version":"1.0.0","engine":"xray","network_type":"cellular","carrier_code":"25001","country_hint":"RU","events":[{"protocol":"vless-reality-tcp","outcome":"success","latency_bucket_ms":"50_150","cascade_step":1,"count":2}]}`)
	params := Params{Operation: "reachability_telemetry", Bearer: "", Telemetry: telemetry}
	client.Validate = func(body []byte, _ profile.Endpoint) error {
		return ValidateReachabilityTelemetryReceipt(body)
	}
	res := client.Run(context.Background(), params)
	if res.Code != "OK" {
		t.Fatalf("reachability_telemetry failed: %+v", res)
	}
	if seenMethod != "POST" || seenPath != ReachabilityTelemetryPath {
		t.Fatalf("unexpected method/path: %s %s", seenMethod, seenPath)
	}
	if seenAuth != "" || seenDPoP != "" {
		t.Fatalf("anonymous telemetry leaked auth headers: auth=%q dpop=%q", seenAuth, seenDPoP)
	}

	// Reject telemetry if bearer is set or protocol is invalid.
	badRaw, _ := json.Marshal(Params{Operation: "reachability_telemetry", Bearer: "secret", Telemetry: telemetry})
	if _, err := ParseParams(badRaw); err == nil {
		t.Fatal("accepted reachability_telemetry with non-empty bearer")
	}
	badProto := json.RawMessage(`{"app_version":"1.0.0","engine":"xray","network_type":"wifi","carrier_code":"","country_hint":"","events":[{"protocol":"unknown-proto","outcome":"success","latency_bucket_ms":"lt50","cascade_step":1,"count":1}]}`)
	badProtoRaw, _ := json.Marshal(Params{Operation: "reachability_telemetry", Bearer: "", Telemetry: badProto})
	if _, err := ParseParams(badProtoRaw); err == nil {
		t.Fatal("accepted invalid protocol in reachability_telemetry")
	}
}
