package fetch

import (
	"encoding/json"
	"net/url"
	"strings"
	"unicode/utf8"

	"netode.local/netcore/common/billing"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
)

const (
	TransactionsPath          = "/api/m/v1/account/transactions"
	BalancePayPath            = "/api/m/v1/billing/balance/pay"
	BalanceTopupLinkPath      = "/api/m/v1/billing/balance/topup-link"
	BillingUpgradePath        = "/api/m/v1/billing/upgrade"
	ReferralInfoPath          = "/api/m/v1/account/referral"
	ReferralListPath          = "/api/m/v1/account/referrals"
	AccountSettingsPath       = "/api/m/v1/account/settings"
	ConsultantChatPath        = "/api/m/v1/support/consultant/chat"
	ReachabilityTelemetryPath = "/api/m/v1/telemetry/reachability"
)

func resetSubscriptionLinkPath(subID string) string {
	return "/api/m/v1/account/subscriptions/" + subID + "/reset-link"
}

func isV1MobileOperation(op string) bool {
	switch op {
	case "transactions", "balance_pay", "balance_topup_link", "billing_upgrade",
		"referral_info", "referral_list", "account_settings",
		"reset_subscription_link", "consultant_chat":
		return true
	default:
		return false
	}
}

func validEngineNameHeader(name string) bool {
	return name == "" || name == "singbox" || name == "xray"
}

func validEngineCapsHeader(caps string) bool {
	if caps == "" {
		return true
	}
	if len(caps) > 256 {
		return false
	}
	for _, ch := range caps {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == ',') {
			return false
		}
	}
	return true
}

func validConsultantSessionID(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for _, ch := range s {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

func validTopupAmount(currency, method string, amount int64) bool {
	switch currency {
	case "EUR":
		return method == "crypto" && amount >= 100 && amount <= 50000
	case "RUB":
		return (method == "sbp" || method == "card_rub") && amount >= 10000 && amount <= 5000000
	default:
		return false
	}
}

func validV1MobileRequest(r MobileRequest) bool {
	switch r.Operation {
	case "transactions", "referral_info", "referral_list":
		return r.Access != "" && r.Refresh == "" && r.Grant == "" && r.Subscription == "" && r.Idempotency == ""

	case "balance_pay":
		_, subOK := profile.SubscriptionVariant(r.Subscription)
		return r.Access != "" && r.Refresh == "" && r.Grant == "" &&
			mobileOperationKey(r.Idempotency) &&
			(r.Subscription == "" || subOK) &&
			billing.PlanDays(r.Plan) != 0 &&
			billing.Opaque(r.CatalogRevision)

	case "balance_topup_link":
		return r.Access != "" && r.Refresh == "" && r.Grant == "" && r.Subscription == "" &&
			mobileOperationKey(r.Idempotency) &&
			validTopupAmount(r.Currency, r.PaymentMethod, r.AmountMinor)

	case "billing_upgrade":
		_, subOK := profile.SubscriptionVariant(r.Subscription)
		return r.Access != "" && r.Refresh == "" && r.Grant == "" &&
			mobileOperationKey(r.Idempotency) &&
			subOK && billing.PlanDays(r.Plan) != 0

	case "account_settings":
		return r.Access != "" && r.Refresh == "" && r.Grant == "" && r.Subscription == "" && r.Idempotency == "" &&
			(r.Currency == "EUR" || r.Currency == "RUB")

	case "reset_subscription_link":
		_, subOK := profile.SubscriptionVariant(r.Subscription)
		return r.Access != "" && r.Refresh == "" && r.Grant == "" &&
			mobileOperationKey(r.Idempotency) && subOK && r.Confirm

	case "consultant_chat":
		msg := strings.TrimSpace(r.Message)
		return r.Refresh == "" && r.Grant == "" && r.Subscription == "" && r.Idempotency == "" &&
			validConsultantSessionID(r.SessionID) &&
			utf8.ValidString(r.Message) && len(msg) >= 1 && utf8.RuneCountInString(r.Message) <= 2000 &&
			(r.Lang == "ru" || r.Lang == "en")
	default:
		return false
	}
}

// --- Response Validators matching docs/MOBILE_API_V1_CONTRACT.md §3.1-§3.9 ---

func ValidateTransactions(body []byte, expectedAccount, thumb string) error {
	var resp struct {
		V                 int    `json:"v"`
		AccountScope      string `json:"account_scope"`
		Thumb             string `json:"device_key_thumbprint"`
		ObservedAt        int64  `json:"observed_at"`
		BalanceEurCents   *int64 `json:"balance_eur_cents"`
		PreferredCurrency string `json:"preferred_currency"`
		Transactions      []struct {
			ID               string `json:"id"`
			Kind             string `json:"kind"`
			PlanID           string `json:"plan_id"`
			Title            string `json:"title"`
			AmountMinor      int64  `json:"amount_minor"`
			Currency         string `json:"currency"`
			AmountEurCents   int64  `json:"amount_eur_cents"`
			Provider         string `json:"provider"`
			Status           string `json:"status"`
			PaymentReference string `json:"payment_reference"`
			CreatedAt        int64  `json:"created_at"`
		} `json:"transactions"`
		Truncated *bool `json:"truncated"`
	}
	if envelope.ExactMembers(body, "v", "account_scope", "device_key_thumbprint", "observed_at",
		"balance_eur_cents", "preferred_currency", "transactions", "truncated") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || resp.AccountScope != expectedAccount || resp.Thumb != thumb ||
		resp.ObservedAt <= 0 || resp.BalanceEurCents == nil || *resp.BalanceEurCents < 0 ||
		(resp.PreferredCurrency != "EUR" && resp.PreferredCurrency != "RUB") ||
		resp.Transactions == nil || len(resp.Transactions) > 50 || resp.Truncated == nil {
		return ErrPolicy
	}
	for _, tx := range resp.Transactions {
		switch tx.Kind {
		case "payment", "topup", "referral", "trial":
		default:
			return ErrPolicy
		}
		switch tx.Status {
		case "pending", "paid", "activation_pending", "active", "failed":
		default:
			return ErrPolicy
		}
		if tx.ID == "" || tx.CreatedAt <= 0 {
			return ErrPolicy
		}
	}
	return nil
}

func ValidateBalancePay(body []byte, expectedAccount, thumb string) error {
	var resp struct {
		V                  int    `json:"v"`
		AccountScope       string `json:"account_scope"`
		Thumb              string `json:"device_key_thumbprint"`
		PaymentID          string `json:"payment_id"`
		SubscriptionID     string `json:"subscription_id"`
		PlanID             string `json:"plan_id"`
		AmountEurCents     *int64 `json:"amount_eur_cents"`
		NewBalanceEurCents *int64 `json:"new_balance_eur_cents"`
		PaymentStatus      string `json:"payment_status"`
		ActivationStatus   string `json:"activation_status"`
		PaidUntil          int64  `json:"paid_until"`
	}
	if envelope.ExactMembers(body, "v", "account_scope", "device_key_thumbprint", "payment_id",
		"subscription_id", "plan_id", "amount_eur_cents", "new_balance_eur_cents",
		"payment_status", "activation_status", "paid_until") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || resp.AccountScope != expectedAccount || resp.Thumb != thumb ||
		resp.PaymentID == "" || resp.SubscriptionID == "" || resp.PlanID == "" ||
		resp.AmountEurCents == nil || *resp.AmountEurCents < 0 ||
		resp.NewBalanceEurCents == nil || *resp.NewBalanceEurCents < 0 ||
		resp.PaymentStatus != "paid" ||
		(resp.ActivationStatus != "activation_pending" && resp.ActivationStatus != "active") ||
		resp.PaidUntil < 0 {
		return ErrPolicy
	}
	return nil
}

func ValidateBalanceTopupLink(body []byte, expectedAccount, thumb string) error {
	var resp struct {
		V                 int    `json:"v"`
		AccountScope      string `json:"account_scope"`
		Thumb             string `json:"device_key_thumbprint"`
		CheckoutID        string `json:"checkout_id"`
		URL               string `json:"url"`
		ExpiresAt         int64  `json:"expires_at"`
		AmountMinor       *int64 `json:"amount_minor"`
		Currency          string `json:"currency"`
		EstimatedEurCents *int64 `json:"estimated_eur_cents"`
	}
	if envelope.ExactMembers(body, "v", "account_scope", "device_key_thumbprint", "checkout_id",
		"url", "expires_at", "amount_minor", "currency", "estimated_eur_cents") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || resp.AccountScope != expectedAccount || resp.Thumb != thumb ||
		resp.CheckoutID == "" || resp.ExpiresAt <= 0 ||
		resp.AmountMinor == nil || *resp.AmountMinor <= 0 ||
		(resp.Currency != "EUR" && resp.Currency != "RUB") ||
		resp.EstimatedEurCents == nil || *resp.EstimatedEurCents <= 0 {
		return ErrPolicy
	}
	u, err := url.Parse(resp.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ErrPolicy
	}
	return nil
}

func ValidateBillingUpgrade(body []byte, expectedAccount, thumb string) error {
	var resp struct {
		V                int    `json:"v"`
		AccountScope     string `json:"account_scope"`
		Thumb            string `json:"device_key_thumbprint"`
		SubscriptionID   string `json:"subscription_id"`
		PlanID           string `json:"plan_id"`
		ActivationStatus string `json:"activation_status"`
		PaidUntil        int64  `json:"paid_until"`
	}
	if envelope.ExactMembers(body, "v", "account_scope", "device_key_thumbprint",
		"subscription_id", "plan_id", "activation_status", "paid_until") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || resp.AccountScope != expectedAccount || resp.Thumb != thumb ||
		resp.SubscriptionID == "" || resp.PlanID == "" ||
		(resp.ActivationStatus != "activation_pending" && resp.ActivationStatus != "active") ||
		resp.PaidUntil < 0 {
		return ErrPolicy
	}
	return nil
}

func ValidateReferralInfo(body []byte, expectedAccount, thumb string) error {
	var resp struct {
		V                  int    `json:"v"`
		AccountScope       string `json:"account_scope"`
		Thumb              string `json:"device_key_thumbprint"`
		ObservedAt         int64  `json:"observed_at"`
		ReferralCode       string `json:"referral_code"`
		ReferralLink       string `json:"referral_link"`
		WebReferralLink    string `json:"web_referral_link"`
		ReferralPercent    *int   `json:"referral_percent"`
		TotalReferrals     *int   `json:"total_referrals"`
		ConvertedReferrals *int   `json:"converted_referrals"`
		EarnedEurCents     *int64 `json:"earned_eur_cents"`
	}
	if envelope.ExactMembers(body, "v", "account_scope", "device_key_thumbprint", "observed_at",
		"referral_code", "referral_link", "web_referral_link", "referral_percent",
		"total_referrals", "converted_referrals", "earned_eur_cents") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || resp.AccountScope != expectedAccount || resp.Thumb != thumb ||
		resp.ObservedAt <= 0 || resp.ReferralCode == "" ||
		resp.ReferralPercent == nil || *resp.ReferralPercent < 0 || *resp.ReferralPercent > 100 ||
		resp.TotalReferrals == nil || *resp.TotalReferrals < 0 ||
		resp.ConvertedReferrals == nil || *resp.ConvertedReferrals < 0 ||
		resp.EarnedEurCents == nil || *resp.EarnedEurCents < 0 {
		return ErrPolicy
	}
	return nil
}

func ValidateReferralList(body []byte, expectedAccount, thumb string) error {
	var resp struct {
		V            int    `json:"v"`
		AccountScope string `json:"account_scope"`
		Thumb        string `json:"device_key_thumbprint"`
		ObservedAt   int64  `json:"observed_at"`
		Referrals    []struct {
			Label          string `json:"label"`
			RegisteredAt   int64  `json:"registered_at"`
			HasPaid        *bool  `json:"has_paid"`
			EarnedEurCents *int64 `json:"earned_eur_cents"`
		} `json:"referrals"`
		Truncated *bool `json:"truncated"`
	}
	if envelope.ExactMembers(body, "v", "account_scope", "device_key_thumbprint", "observed_at",
		"referrals", "truncated") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || resp.AccountScope != expectedAccount || resp.Thumb != thumb ||
		resp.ObservedAt <= 0 || resp.Referrals == nil || len(resp.Referrals) > 50 || resp.Truncated == nil {
		return ErrPolicy
	}
	for _, ref := range resp.Referrals {
		if ref.Label == "" || ref.RegisteredAt <= 0 || ref.HasPaid == nil || ref.EarnedEurCents == nil || *ref.EarnedEurCents < 0 {
			return ErrPolicy
		}
	}
	return nil
}

func ValidateAccountSettings(body []byte, expectedAccount, thumb string) error {
	var resp struct {
		V                 int    `json:"v"`
		AccountScope      string `json:"account_scope"`
		Thumb             string `json:"device_key_thumbprint"`
		PreferredCurrency string `json:"preferred_currency"`
	}
	if envelope.ExactMembers(body, "v", "account_scope", "device_key_thumbprint", "preferred_currency") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || resp.AccountScope != expectedAccount || resp.Thumb != thumb ||
		(resp.PreferredCurrency != "EUR" && resp.PreferredCurrency != "RUB") {
		return ErrPolicy
	}
	return nil
}

func ValidateResetSubscriptionLink(body []byte, expectedAccount, thumb, expectedSub string) error {
	var resp struct {
		V                      int    `json:"v"`
		AccountScope           string `json:"account_scope"`
		Thumb                  string `json:"device_key_thumbprint"`
		SubscriptionID         string `json:"subscription_id"`
		ResetStatus            string `json:"reset_status"`
		ProfileRefreshRequired *bool  `json:"profile_refresh_required"`
		RevokedGuestSessions   *int   `json:"revoked_guest_sessions"`
	}
	if envelope.ExactMembers(body, "v", "account_scope", "device_key_thumbprint", "subscription_id",
		"reset_status", "profile_refresh_required", "revoked_guest_sessions") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || resp.AccountScope != expectedAccount || resp.Thumb != thumb ||
		resp.SubscriptionID != expectedSub ||
		(resp.ResetStatus != "completed" && resp.ResetStatus != "queued") ||
		resp.ProfileRefreshRequired == nil ||
		resp.RevokedGuestSessions == nil || *resp.RevokedGuestSessions < 0 {
		return ErrPolicy
	}
	return nil
}

func ValidateConsultantChat(body []byte) error {
	var resp struct {
		V        int    `json:"v"`
		Reply    string `json:"reply"`
		Escalate *bool  `json:"escalate"`
		Blocked  *bool  `json:"blocked"`
	}
	if envelope.ExactMembers(body, "v", "reply", "escalate", "blocked") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || !utf8.ValidString(resp.Reply) || len(resp.Reply) > 16000 ||
		resp.Escalate == nil || resp.Blocked == nil {
		return ErrPolicy
	}
	return nil
}

// validReachabilityTelemetry validates the anonymous telemetry summary strictly
// matching docs/MOBILE_API_V1_CONTRACT.md §3.9 (D23).
func validReachabilityTelemetry(raw json.RawMessage) bool {
	if len(raw) == 0 || len(raw) > 8192 {
		return false
	}
	if envelope.ExactMembers(raw, "app_version", "engine", "network_type", "carrier_code", "country_hint", "events") != nil {
		return false
	}
	var payload struct {
		AppVersion  string            `json:"app_version"`
		Engine      string            `json:"engine"`
		NetworkType string            `json:"network_type"`
		CarrierCode string            `json:"carrier_code"`
		CountryHint string            `json:"country_hint"`
		Events      []json.RawMessage `json:"events"`
	}
	if envelope.DecodeStrict(raw, &payload) != nil {
		return false
	}
	if len(payload.AppVersion) < 1 || len(payload.AppVersion) > 32 || !utf8.ValidString(payload.AppVersion) {
		return false
	}
	if payload.Engine != "singbox" && payload.Engine != "xray" {
		return false
	}
	if payload.NetworkType != "wifi" && payload.NetworkType != "cellular" && payload.NetworkType != "other" {
		return false
	}
	if payload.CarrierCode != "" {
		if len(payload.CarrierCode) < 5 || len(payload.CarrierCode) > 6 {
			return false
		}
		for _, ch := range payload.CarrierCode {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	if payload.CountryHint != "" {
		if len(payload.CountryHint) != 2 || payload.CountryHint[0] < 'A' || payload.CountryHint[0] > 'Z' || payload.CountryHint[1] < 'A' || payload.CountryHint[1] > 'Z' {
			return false
		}
	}
	if len(payload.Events) < 1 || len(payload.Events) > 20 {
		return false
	}
	for _, evRaw := range payload.Events {
		if envelope.ExactMembers(evRaw, "protocol", "outcome", "latency_bucket_ms", "cascade_step", "count") != nil {
			return false
		}
		var ev struct {
			Protocol        string `json:"protocol"`
			Outcome         string `json:"outcome"`
			LatencyBucketMs string `json:"latency_bucket_ms"`
			CascadeStep     int    `json:"cascade_step"`
			Count           int    `json:"count"`
		}
		if envelope.DecodeStrict(evRaw, &ev) != nil {
			return false
		}
		switch ev.Protocol {
		case "vless-reality-tcp", "vless-reality-xhttp", "shadowtls-v3", "hysteria2-salamander":
		default:
			return false
		}
		switch ev.Outcome {
		case "success", "timeout", "reset", "tls_error", "probe_failed":
		default:
			return false
		}
		switch ev.LatencyBucketMs {
		case "lt50", "50_150", "150_500", "gt500", "none":
		default:
			return false
		}
		if ev.CascadeStep < 1 || ev.CascadeStep > 10 || ev.Count < 1 || ev.Count > 1000 {
			return false
		}
	}
	return true
}

func ValidateReachabilityTelemetryReceipt(body []byte) error {
	var resp struct {
		V            int   `json:"v"`
		Accepted     *bool `json:"accepted"`
		EventsStored *int  `json:"events_stored"`
	}
	if envelope.ExactMembers(body, "v", "accepted", "events_stored") != nil ||
		envelope.DecodeStrict(body, &resp) != nil ||
		resp.V != 1 || resp.Accepted == nil || !*resp.Accepted ||
		resp.EventsStored == nil || *resp.EventsStored < 0 {
		return ErrPolicy
	}
	return nil
}
