package netapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"netode.local/netcore/common/account"
	"netode.local/netcore/common/billing"
	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/subscription"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/engine"
	"strings"
	"sync"
	"syscall"
	"time"
)

type MobilePlatform interface {
	ProtectNode(fd int32) error
	Certificates() string
	Proof(method, target, access, nonce string) (string, error)
}
type MobileSession struct {
	mu             sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	ran            bool
	client         fetch.Client
	request        fetch.MobileRequest
	platform       MobilePlatform
	thumb          string
	now            int64
	state          []byte
	validationCode string
}

func NewMobileSession(state, request, pinnedRoot, cacheScope, sessionScope, clock []byte, thumb string, platform MobilePlatform) (*MobileSession, error) {
	return newMobileSession(state, request, pinnedRoot, cacheScope, sessionScope, clock, thumb, platform, "lab")
}
func NewStagingMobileSession(state, request, pinnedRoot, cacheScope, sessionScope, clock []byte, thumb string, platform MobilePlatform) (*MobileSession, error) {
	return newMobileSession(state, request, pinnedRoot, cacheScope, sessionScope, clock, thumb, platform, "staging")
}
func NewProductionMobileSession(state, request, pinnedRoot, cacheScope, sessionScope, clock []byte, thumb string, platform MobilePlatform) (*MobileSession, error) {
	return newMobileSession(state, request, pinnedRoot, cacheScope, sessionScope, clock, thumb, platform, "production")
}
func newMobileSession(state, request, pinnedRoot, cacheScope, sessionScope, clock []byte, thumb string, platform MobilePlatform, realm string) (*MobileSession, error) {
	// The supplied clock sample precedes JNI entry. Include platform certificate
	// loading in elapsed validation time, which can be slow on older Android devices.
	created := time.Now()
	if platform == nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
	root, e := trust.DecodeRoot(pinnedRoot)
	if e != nil {
		return nil, errors.New("TRUST_UNCONFIGURED")
	}
	var scope envelope.Scope
	var sample cache.Sample
	if envelope.DecodeStrict(cacheScope, &scope) != nil || envelope.DecodeStrict(clock, &sample) != nil {
		return nil, errors.New("INVALID_CONTEXT")
	}
	r, e := fetch.ParseMobile(request)
	if e != nil || fetch.ValidateMobileRealm(realm, r.Operation, nil) != nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
	if r.Operation == "profile" && r.EngineName == "" {
		if eng, engErr := engine.Default(); engErr == nil {
			caps := eng.Caps()
			r.EngineName = caps.Name
			if r.EngineCaps == "" {
				var canonical []string
				for _, p := range caps.Protocols {
					switch p {
					case engine.ProtocolVLESSRealityTCP, engine.ProtocolVLESSRealityXHTTP, engine.ProtocolShadowTLSv3, engine.ProtocolHysteria2:
						canonical = append(canonical, string(p))
					}
				}
				r.EngineCaps = strings.Join(canonical, ",")
			}
		}
	}
	var expected envelope.Scope
	if envelope.DecodeStrict(sessionScope, &expected) != nil {
		return nil, errors.New("INVALID_CONTEXT")
	}
	_, selectedVariant := profile.VariantSubscription(expected.ProfileVariant)
	if expected.DeviceKeyThumbprint != thumb || expected.ProfileVariant != "singbox-v1" && !(realm == "production" && (selectedVariant || profile.GuestVariant(expected.ProfileVariant))) {
		return nil, errors.New("INVALID_CONTEXT")
	}
	prepare := cache.PrepareFetch
	if realm == "production" {
		prepare = cache.PrepareMobileFetch
	}
	nodes, m, e := prepare(state, root, scope, sample)
	if e != nil {
		return nil, errors.New(cache.Code(e))
	}
	if fetch.ValidateMobileRealm(realm, r.Operation, m.Edges) != nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
	if r.Operation == "guest_session" && m.AuthorizeGuestSource(&r) != nil {
		return nil, errors.New("FETCH_POLICY_REJECTED")
	}
	now, e := cache.CurrentTime(state, root, sample)
	if e != nil {
		return nil, errors.New(cache.Code(e))
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(platform.Certificates())) {
		return nil, errors.New("FETCH_TRUST_UNAVAILABLE")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &MobileSession{ctx: ctx, cancel: cancel, request: r, platform: platform, thumb: thumb, now: now, state: append([]byte(nil), state...)}
	s.client = fetch.Client{MobileRealm: realm, Nodes: nodes, Edges: m.Edges, Roots: roots, Dial: func(ctx context.Context, n profile.Endpoint, target string) (net.Conn, error) {
		return dialNode(ctx, n, target, platform)
	}, Validate: func(body []byte, _ profile.Endpoint) error {
		if r.Operation == "support_list" || r.Operation == "support_open" {
			return fetch.ValidateSupportTickets(body, expected.AccountScope, thumb)
		}
		switch r.Operation {
		case "support_v2_list":
			return fetch.ValidateSupportV2Tickets(body, expected.AccountScope, thumb)
		case "support_v2_thread", "support_v2_create", "support_v2_reply":
			return fetch.ValidateSupportV2Thread(body, expected.AccountScope, thumb)
		case "support_v2_upload_attachment":
			return fetch.ValidateSupportV2AttachmentUpload(body, expected.AccountScope, thumb)
		case "support_v2_download_attachment":
			return fetch.ValidateSupportV2AttachmentBinary(body)
		}
		switch r.Operation {
		case "transactions":
			return fetch.ValidateTransactions(body, expected.AccountScope, thumb)
		case "balance_pay":
			return fetch.ValidateBalancePay(body, expected.AccountScope, thumb)
		case "balance_topup_link":
			return fetch.ValidateBalanceTopupLink(body, expected.AccountScope, thumb)
		case "billing_upgrade":
			return fetch.ValidateBillingUpgrade(body, expected.AccountScope, thumb)
		case "referral_info":
			return fetch.ValidateReferralInfo(body, expected.AccountScope, thumb)
		case "referral_list":
			return fetch.ValidateReferralList(body, expected.AccountScope, thumb)
		case "account_settings":
			return fetch.ValidateAccountSettings(body, expected.AccountScope, thumb)
		case "reset_subscription_link":
			return fetch.ValidateResetSubscriptionLink(body, expected.AccountScope, thumb, r.Subscription)
		case "consultant_chat":
			return fetch.ValidateConsultantChat(body)
		}
		switch r.Operation {
		case "account_close_password", "account_close_google", "account_close_telegram":
			return fetch.ValidateAccountClosure(body)
		case "account_close_tg_start":
			return fetch.ValidateTelegramStart(body)
		case "account_close_tg_poll":
			return fetch.ValidateAccountClosurePoll(body)
		}
		if r.Operation == "tg_start" || r.Operation == "tg_link_start" {
			return fetch.ValidateTelegramStart(body)
		}
		if r.Operation == "tg_poll" {
			return fetch.ValidateApprovalPoll(body, thumb, now+int64(time.Since(created).Seconds()), 3)
		}
		if r.Operation == "tg_link_poll" {
			return fetch.ValidateTelegramLinkPoll(body)
		}
		if r.Operation == "tg_link_code" || r.Operation == "tg_link_code_status" {
			return fetch.ValidateTelegramCodeLink(body)
		}
		if r.Operation == "google_link" {
			return fetch.ValidateGoogleLink(body)
		}
		if r.Operation == "pair_claim" {
			return fetch.ValidatePairClaim(body)
		}
		if r.Operation == "pair_poll" {
			return fetch.ValidateApprovalPoll(body, thumb, now+int64(time.Since(created).Seconds()), 2)
		}
		if r.Operation == "account_info" {
			_, err := account.Decode(body, expected.AccountScope, thumb, now+int64(time.Since(created).Seconds()))
			return err
		}
		if r.Operation == "devices" || r.Operation == "device_revoke" {
			return account.ValidateDevices(body, expected.AccountScope, thumb)
		}
		if r.Operation == "trial_offer" {
			return account.ValidateTrialOffer(body, expected.AccountScope, thumb)
		}
		if r.Operation == "trial_activate" {
			return account.ValidateTrialReceipt(body, expected.AccountScope, thumb)
		}
		if r.Operation == "email_resend" || r.Operation == "email_password" {
			_, err := account.DecodeReceipt(body, expected.AccountScope, thumb, r.Idempotency)
			return err
		}
		if r.Operation == "password_change" {
			return account.ValidatePasswordChange(body, expected.AccountScope, thumb, r.Idempotency)
		}
		if r.Operation == "checkout_link" || r.Operation == "checkout_resume" {
			v, err := billing.DecodeCheckoutLink(body, now+int64(time.Since(created).Seconds()))
			if err != nil {
				return err
			}
			if r.Operation == "checkout_resume" && v.ID != r.CheckoutID {
				return billing.ErrSnapshot
			}
			return nil
		}
		if r.Operation == "checkout_status" {
			v, err := billing.DecodeCheckoutStatus(body, expected.AccountScope, thumb, now+int64(time.Since(created).Seconds()))
			if err != nil {
				return err
			}
			if v.ID != r.CheckoutID {
				return billing.ErrSnapshot
			}
			return nil
		}
		if r.Operation == "billing_plans" {
			_, err := billing.DecodeCatalog(body, expected.AccountScope, thumb, now+int64(time.Since(created).Seconds()))
			return err
		}
		if r.Operation == "billing_quote" {
			q, err := billing.DecodeQuote(body, expected.AccountScope, thumb, now+int64(time.Since(created).Seconds()))
			if err != nil {
				return err
			}
			target := ""
			if q.Subscription != nil {
				target = *q.Subscription
			}
			if q.PlanID != r.Plan || q.Method != r.PaymentMethod || q.Revision != r.CatalogRevision || target != r.Subscription {
				return billing.ErrSnapshot
			}
			return nil
		}
		if r.Operation == "logout" {
			return fetch.ValidateLogout(body)
		}
		if r.Operation == "subscription" {
			_, err := subscription.Decode(body, expected.AccountScope, thumb, now+int64(time.Since(created).Seconds()))
			return err
		}
		if r.Operation == "subscriptions" {
			_, err := subscription.DecodeInventory(body, expected.AccountScope, thumb, now+int64(time.Since(created).Seconds()))
			return err
		}
		if r.Operation == "subscription_link" {
			return subscription.ValidateLink(body, expected.AccountScope, thumb, r.Subscription)
		}
		if r.Operation == "profile" {
			req, _ := json.Marshal(map[string]any{"v": 2, "id": "mobile-verify", "op": "install_profile", "params": map[string]any{"envelope": json.RawMessage(body)}})
			latest := sample
			latest.Elapsed += time.Since(created).Milliseconds()
			_, e := cache.Apply(s.state, req, root, expected, latest)
			if e != nil {
				s.validationCode = cache.Code(e)
			} else {
				s.validationCode = ""
			}
			return e
		}
		parse := fetch.ParseLabTokens
		if realm == "staging" {
			parse = fetch.ParseStagingTokens
		} else if realm == "production" {
			parse = fetch.ParseProductionTokens
			if r.Operation == "guest_session" || r.Operation == "refresh" && profile.GuestVariant(expected.ProfileVariant) {
				parse = fetch.ParseGuestTokens
			}
		}
		validated, e := parse(body, thumb, now+int64(time.Since(created).Seconds()))
		if e == nil && r.Operation == "register" && !validated.AccountOnly {
			return errors.New("FETCH_RESPONSE_REJECTED")
		}
		return e
	}}
	if realm == "production" {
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
func (s *MobileSession) Cancel() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ran {
		clear(s.state)
		s.state = nil
		s.request = fetch.MobileRequest{}
		s.platform = nil
		s.client.Nodes = nil
		s.client.Dial = nil
		s.client.DirectDial = nil
		s.client.Validate = nil
	}
}
func (s *MobileSession) Run() ([]byte, error) {
	s.mu.Lock()
	if s.ran {
		s.mu.Unlock()
		return nil, errors.New("FETCH_ALREADY_RUN")
	}
	s.ran = true
	s.mu.Unlock()
	defer s.cancel()
	defer func() {
		clear(s.state)
		s.state = nil
		s.request = fetch.MobileRequest{}
		s.platform = nil
		s.client = fetch.Client{}
	}()
	if s.ctx.Err() != nil {
		return json.Marshal(fetch.Result{Code: "FETCH_CANCELLED", Attempts: []fetch.Attempt{}})
	}
	r := s.client.RunMobile(s.ctx, s.request, func(method, target, access, nonce string) (string, error) {
		if s.ctx.Err() != nil {
			return "", s.ctx.Err()
		}
		return s.platform.Proof(method, target, access, nonce)
	})
	if s.ctx.Err() != nil {
		clear(r.Body)
		r.Body = nil
		r.Code = "FETCH_CANCELLED"
	}
	raw, e := json.Marshal(struct {
		fetch.Result
		ValidationCode string `json:"validation_code,omitempty"`
	}{r, s.validationCode})
	clear(r.Body)
	return raw, e
}
func ValidateMobileTokens(raw []byte, thumb string, now int64) ([]byte, error) {
	r, e := fetch.ParseLabTokens(raw, thumb, now)
	if e != nil {
		return nil, errors.New("SESSION_RESPONSE_REJECTED")
	}
	return json.Marshal(r)
}

func ValidateStagingMobileTokens(raw []byte, thumb string, now int64) ([]byte, error) {
	r, e := fetch.ParseStagingTokens(raw, thumb, now)
	if e != nil {
		return nil, errors.New("SESSION_RESPONSE_REJECTED")
	}
	return json.Marshal(r)
}
func ValidateProductionMobileTokens(raw []byte, thumb string, now int64) ([]byte, error) {
	r, e := fetch.ParseProductionTokens(raw, thumb, now)
	if e != nil {
		return nil, errors.New("SESSION_RESPONSE_REJECTED")
	}
	return json.Marshal(r)
}

func ValidateGuestMobileTokens(raw []byte, thumb string, now int64) ([]byte, error) {
	tokens, err := fetch.ParseGuestTokens(raw, thumb, now)
	if err != nil {
		return nil, err
	}
	return json.Marshal(tokens)
}
func StoredProfileScope(raw, pinnedRoot []byte) ([]byte, error) {
	root, e := trust.DecodeRoot(pinnedRoot)
	if e != nil {
		return nil, e
	}
	scope, ok, e := cache.StoredScope(raw, root)
	if e != nil {
		return nil, e
	}
	if !ok {
		return nil, nil
	}
	return json.Marshal(scope)
}
func CoreTime(raw, pinnedRoot, clock []byte) (int64, error) {
	root, e := trust.DecodeRoot(pinnedRoot)
	if e != nil {
		return 0, e
	}
	var sample cache.Sample
	if envelope.DecodeStrict(clock, &sample) != nil {
		return 0, errors.New("INVALID_CONTEXT")
	}
	return cache.CurrentTime(raw, root, sample)
}
