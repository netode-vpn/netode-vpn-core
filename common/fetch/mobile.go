package fetch

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"netode.local/netcore/common/account"
	"netode.local/netcore/common/billing"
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
	Operation       string          `json:"operation"`
	Access          string          `json:"access"`
	Refresh         string          `json:"refresh"`
	Grant           string          `json:"grant"`
	Subscription    string          `json:"subscription_id"`
	Idempotency     string          `json:"idempotency_key"`
	Email           string          `json:"email,omitempty"`
	Password        string          `json:"password,omitempty"`
	CurrentPassword string          `json:"current_password,omitempty"`
	Confirmation    string          `json:"confirmation,omitempty"`
	NewPassword     string          `json:"new_password,omitempty"`
	DeviceID        string          `json:"device_id,omitempty"`
	DeviceModel     string          `json:"device_model,omitempty"`
	AppVersion      string          `json:"app_version,omitempty"`
	ReferralCode    string          `json:"referral_code,omitempty"`
	TelegramCode    string          `json:"telegram_code,omitempty"`
	DeviceName      string          `json:"device_name,omitempty"`
	GoogleIDToken   string          `json:"id_token,omitempty"`
	CodeChallenge   string          `json:"code_challenge,omitempty"`
	CodeVerifier    string          `json:"code_verifier,omitempty"`
	RequestID       string          `json:"request_id,omitempty"`
	PairCredential  string          `json:"credential,omitempty"`
	PairMode        string          `json:"mode,omitempty"`
	ClaimKey        string          `json:"claim_key,omitempty"`
	GuestSource     string          `json:"guest_source,omitempty"`
	GuestRefresh    string          `json:"guest_refresh_token,omitempty"`
	TrialOffer      json.RawMessage `json:"trial_offer,omitempty"`
	guestToken      string
	Plan            string `json:"plan_id,omitempty"`
	PaymentMethod   string `json:"payment_method,omitempty"`
	CatalogRevision string `json:"catalog_revision,omitempty"`
	QuoteID         string `json:"quote_id,omitempty"`
	CheckoutID      string `json:"checkout_id,omitempty"`
	Subject         string   `json:"subject,omitempty"`
	Message         string   `json:"message,omitempty"`
	TicketID        string   `json:"ticket_id,omitempty"`
	AttachmentID    string   `json:"attachment_id,omitempty"`
	AttachmentIDs   []string `json:"attachment_ids,omitempty"`
	UploadPath      string   `json:"upload_path,omitempty"`
	ContentType     string   `json:"content_type,omitempty"`
	AmountMinor     int64    `json:"amount_minor,omitempty"`
	Currency        string `json:"currency,omitempty"`
	Confirm         bool   `json:"confirm,omitempty"`
	SessionID       string `json:"session_id,omitempty"`
	Lang            string `json:"lang,omitempty"`
	EngineName      string `json:"engine_name,omitempty"`
	EngineCaps      string `json:"engine_caps,omitempty"`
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

func telegramCodeValid(code string) bool {
	if len(code) != 14 {
		return false
	}
	for i, ch := range code {
		if i == 4 || i == 9 {
			if ch != '-' {
				return false
			}
		} else if !strings.ContainsRune("23456789ABCDEFGHJKLMNPQRSTUVWXYZ", ch) {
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
	switch r.Operation {
	case "account_close_password":
		fields = append(fields, "current_password", "confirmation")
	case "account_close_google":
		fields = append(fields, "id_token", "confirmation")
	case "account_close_telegram":
		fields = append(fields, "request_id", "code_verifier", "confirmation")
	case "account_close_tg_start":
		fields = append(fields, "code_challenge", "device_name")
	case "account_close_tg_poll":
		fields = append(fields, "request_id", "code_verifier")
	}
	if strings.HasPrefix(r.Operation, "account_close_") &&
		(r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "") {
		return r, ErrPolicy
	}
	if accountCloseSubmit(r.Operation) && r.Confirmation != "ЗАКРЫТЬ" {
		return r, ErrPolicy
	}
	if r.Operation == "device_revoke" {
		fields = append(fields, "device_id")
	}
	if r.Operation == "account_info" || r.Operation == "devices" {
		var members map[string]json.RawMessage
		_ = json.Unmarshal(raw, &members)
		for _, name := range []string{"device_model", "app_version"} {
			if value, present := members[name]; present {
				if string(value) == "null" {
					return r, ErrPolicy
				}
				fields = append(fields, name)
			}
		}
		if !utf8.ValidString(r.DeviceModel) || !utf8.ValidString(r.AppVersion) ||
			utf8.RuneCountInString(r.DeviceModel) > 80 || utf8.RuneCountInString(r.AppVersion) > 32 {
			return r, ErrPolicy
		}
	}
	if r.Operation == "password_change" {
		fields = append(fields, "current_password", "new_password")
	}
	if r.Operation == "staging_login" || r.Operation == "password_login" || r.Operation == "account_login" || r.Operation == "register" || r.Operation == "email_password" {
		fields = append(fields, "email", "password")
	}
	if r.Operation == "register" {
		var members map[string]json.RawMessage
		_ = json.Unmarshal(raw, &members)
		if value, present := members["referral_code"]; present {
			var referral string
			if string(value) == "null" || json.Unmarshal(value, &referral) != nil {
				return r, ErrPolicy
			}
			fields = append(fields, "referral_code")
		}
	}
	if r.Operation == "telegram_code" {
		fields = append(fields, "telegram_code", "device_name")
	}
	if r.Operation == "tg_link_code" {
		fields = append(fields, "telegram_code")
	}
	if r.Operation == "tg_link_code_status" {
		fields = append(fields, "request_id")
	}
	if r.Operation == "google" || r.Operation == "google_link" {
		fields = append(fields, "id_token")
	}
	if r.Operation == "tg_start" || r.Operation == "tg_link_start" {
		fields = append(fields, "code_challenge", "device_name")
	}
	if r.Operation == "tg_poll" || r.Operation == "tg_link_poll" {
		fields = append(fields, "request_id", "code_verifier")
	}
	if r.Operation == "pair_claim" {
		fields = append(fields, "credential", "mode", "claim_key", "device_name")
	}
	if r.Operation == "pair_poll" {
		fields = append(fields, "request_id", "claim_key")
	}
	if r.Operation == "guest_session" {
		fields = append(fields, "guest_source")
	}
	if r.Operation == "guest_upgrade" {
		fields = append(fields, "guest_refresh_token")
	}
	if r.Operation == "trial_activate" {
		fields = append(fields, "trial_offer")
	}
	if r.Operation == "billing_quote" {
		fields = append(fields, "plan_id", "payment_method", "catalog_revision")
	}
	if r.Operation == "checkout_link" {
		fields = append(fields, "quote_id")
	}
	if r.Operation == "checkout_status" || r.Operation == "checkout_resume" {
		fields = append(fields, "checkout_id")
	}
	if r.Operation == "support_open" {
		fields = append(fields, "subject", "message")
	}
	if r.Operation == "support_v2_thread" {
		fields = append(fields, "ticket_id")
	}
	if r.Operation == "support_v2_create" {
		fields = append(fields, "subject", "message", "attachment_ids")
	}
	if r.Operation == "support_v2_reply" {
		fields = append(fields, "ticket_id", "message", "attachment_ids")
	}
	if r.Operation == "support_v2_upload_attachment" {
		fields = append(fields, "upload_path", "content_type")
	}
	if r.Operation == "support_v2_download_attachment" {
		fields = append(fields, "attachment_id")
	}
	if r.Operation == "balance_pay" {
		fields = append(fields, "plan_id", "catalog_revision")
	}
	if r.Operation == "balance_topup_link" {
		fields = append(fields, "amount_minor", "currency", "payment_method")
	}
	if r.Operation == "billing_upgrade" {
		fields = append(fields, "plan_id")
	}
	if r.Operation == "account_settings" {
		fields = append(fields, "currency")
	}
	if r.Operation == "reset_subscription_link" {
		fields = append(fields, "confirm")
	}
	if r.Operation == "consultant_chat" {
		fields = append(fields, "session_id", "message", "lang")
	}
	if r.Operation == "profile" {
		var members map[string]json.RawMessage
		_ = json.Unmarshal(raw, &members)
		for _, name := range []string{"engine_name", "engine_caps"} {
			if value, present := members[name]; present {
				if string(value) == "null" {
					return r, ErrPolicy
				}
				fields = append(fields, name)
			}
		}
		if !validEngineNameHeader(r.EngineName) || !validEngineCapsHeader(r.EngineCaps) {
			return r, ErrPolicy
		}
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
	case "support_list", "support_open":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" ||
			r.Operation == "support_list" && r.Idempotency != "" ||
			r.Operation == "support_open" && !ValidSupportInput(r.Subject, r.Message, r.Idempotency) {
			return r, ErrPolicy
		}
	case "support_v2_list":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" || r.Idempotency != "" {
			return r, ErrPolicy
		}
	case "support_v2_thread":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" || r.Idempotency != "" ||
			!parsePositiveTicketID(r.TicketID) {
			return r, ErrPolicy
		}
	case "support_v2_create":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" ||
			!ValidSupportV2Create(r.Subject, r.Message, r.AttachmentIDs, r.Idempotency) {
			return r, ErrPolicy
		}
	case "support_v2_reply":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" ||
			!ValidSupportV2Reply(r.TicketID, r.Message, r.AttachmentIDs, r.Idempotency) {
			return r, ErrPolicy
		}
	case "support_v2_upload_attachment":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" || r.Idempotency != "" ||
			!ValidSupportMediaContentType(r.ContentType) || r.UploadPath == "" || len(r.UploadPath) > 512 {
			return r, ErrPolicy
		}
	case "support_v2_download_attachment":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" || r.Idempotency != "" ||
			!validSupportAttachmentID(r.AttachmentID) {
			return r, ErrPolicy
		}
	case "trial_offer", "trial_activate":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" ||
			r.Operation == "trial_offer" && r.Idempotency != "" {
			return r, ErrPolicy
		}
		if r.Operation == "trial_activate" {
			if _, err := account.DecodeTrialLimits(r.TrialOffer); err != nil || !mobileSecret(r.Idempotency) {
				return r, ErrPolicy
			}
		}
	case "guest_session":
		if _, err := subscriptionURL(r.GuestSource, false); err != nil || !mobileSecret(r.Idempotency) ||
			r.Access != "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" {
			return r, ErrPolicy
		}
	case "guest_upgrade":
		if !mobileSecret(r.GuestRefresh) || !mobileSecret(r.Refresh) || !mobileSecret(r.Idempotency) ||
			r.Access == "" || r.Grant != "" || r.Subscription != "" {
			return r, ErrPolicy
		}
	case "pair_claim", "pair_poll":
		if !mobileSecret(r.ClaimKey) || r.Access != "" || r.Refresh != "" || r.Grant != "" ||
			r.Subscription != "" || r.Idempotency != "" {
			return r, ErrPolicy
		}
		if r.Operation == "pair_poll" {
			if !mobileSecret(r.RequestID) {
				return r, ErrPolicy
			}
		} else if !pairCredentialValid(r.PairMode, r.PairCredential) || r.DeviceName == "" ||
			!utf8.ValidString(r.DeviceName) || utf8.RuneCountInString(r.DeviceName) > 80 {
			return r, ErrPolicy
		}
	case "tg_start", "tg_link_start", "account_close_tg_start":
		if !mobileSecret(r.CodeChallenge) || !mobileSecret(r.Idempotency) || r.DeviceName == "" ||
			!utf8.ValidString(r.DeviceName) || utf8.RuneCountInString(r.DeviceName) > 80 ||
			(r.Access != "") != (r.Operation != "tg_start") || r.Refresh != "" || r.Grant != "" || r.Subscription != "" {
			return r, ErrPolicy
		}
	case "tg_poll", "tg_link_poll", "account_close_tg_poll", "account_close_telegram":
		if !mobileSecret(r.RequestID) || !mobileSecret(r.CodeVerifier) || r.Idempotency != "" ||
			(r.Access != "") != (r.Operation != "tg_poll") || r.Refresh != "" || r.Grant != "" || r.Subscription != "" {
			return r, ErrPolicy
		}
	case "tg_link_code", "tg_link_code_status":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" {
			return r, ErrPolicy
		}
		if r.Operation == "tg_link_code" && (!mobileSecret(r.Idempotency) || !telegramCodeValid(r.TelegramCode)) ||
			r.Operation == "tg_link_code_status" && (r.Idempotency != "" || !mobileSecret(r.RequestID)) {
			return r, ErrPolicy
		}
	case "google", "google_link", "account_close_google":
		parts := strings.Split(r.GoogleIDToken, ".")
		if len(r.GoogleIDToken) > 8000 || len(parts) != 3 || !mobileSecret(r.Idempotency) ||
			(r.Access != "") != (r.Operation != "google") || r.Refresh != "" || r.Grant != "" || r.Subscription != "" {
			return r, ErrPolicy
		}
		for _, part := range parts {
			if decoded, err := base64.RawURLEncoding.Strict().DecodeString(part); err != nil || len(decoded) == 0 {
				return r, ErrPolicy
			} else {
				clear(decoded)
			}
		}
	case "telegram_code":
		if !telegramCodeValid(r.TelegramCode) || r.DeviceName == "" || len(r.DeviceName) > 320 ||
			!mobileOperationKey(r.Idempotency) || r.Access != "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" {
			return r, ErrPolicy
		}
	case "password_change":
		if len(r.CurrentPassword) < 8 || len(r.CurrentPassword) > 1024 || !utf8.ValidString(r.CurrentPassword) ||
			utf8.RuneCountInString(r.NewPassword) < 8 || len(r.NewPassword) > 1024 || !utf8.ValidString(r.NewPassword) ||
			r.CurrentPassword == r.NewPassword || r.Access == "" || r.Refresh != "" ||
			r.Grant != "" || r.Subscription != "" || !mobileSecret(r.Idempotency) {
			return r, ErrPolicy
		}
	case "account_close_password":
		if len(r.CurrentPassword) < 8 || len(r.CurrentPassword) > 1024 ||
			!utf8.ValidString(r.CurrentPassword) || r.Idempotency != "" {
			return r, ErrPolicy
		}
	case "register", "email_password":
		parts := strings.Split(r.Email, "@")
		setting := r.Operation == "email_password"
		if r.Email != strings.ToLower(strings.TrimSpace(r.Email)) || !utf8.ValidString(r.Email) || len(r.Email) > 255 || len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") || strings.ContainsAny(r.Email, " \r\n\t") || utf8.RuneCountInString(r.Password) < 8 || len(r.Password) > 1024 || !utf8.ValidString(r.Password) || !mobileOperationKey(r.Idempotency) || (r.Access != "") != setting || r.Refresh != "" || r.Grant != "" || r.Subscription != "" || len(r.ReferralCode) > 64 || setting && !mobileSecret(r.Idempotency) {
			return r, ErrPolicy
		}
		for _, ch := range r.ReferralCode {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
				return r, ErrPolicy
			}
		}
	case "checkout_link", "checkout_status", "checkout_resume":
		id := r.QuoteID
		if r.Operation != "checkout_link" {
			id = r.CheckoutID
		}
		if !billing.Opaque(id) || r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" ||
			(r.Operation == "checkout_status" && r.Idempotency != "") || (r.Operation != "checkout_status" && !mobileOperationKey(r.Idempotency)) {
			return r, ErrPolicy
		}
	case "billing_quote":
		_, valid := profile.SubscriptionVariant(r.Subscription)
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Idempotency != "" || r.Subscription != "" && !valid || billing.PlanDays(r.Plan) == 0 || billing.MethodCurrency(r.PaymentMethod) == "" || !billing.Opaque(r.CatalogRevision) {
			return r, ErrPolicy
		}
	case "staging_login", "password_login", "account_login":
		minimum := 8
		if r.Operation == "staging_login" {
			minimum = 12
			if !strings.HasSuffix(r.Email, ".invalid") {
				return r, ErrPolicy
			}
		}
		parts := strings.Split(r.Email, "@")
		if r.Email != strings.ToLower(strings.TrimSpace(r.Email)) || !utf8.ValidString(r.Email) || len(r.Email) > 255 || len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") || strings.ContainsAny(r.Email, " \r\n\t") || len(r.Password) < minimum || len(r.Password) > 1024 || !utf8.ValidString(r.Password) || !(identifier(r.Subscription) || r.Operation != "staging_login" && r.Subscription == "") || r.Operation == "account_login" && r.Subscription != "" || !mobileOperationKey(r.Idempotency) || r.Access != "" || r.Refresh != "" || r.Grant != "" {
			return r, ErrPolicy
		}
		if r.Operation == "password_login" && r.Subscription != "" {
			if len(r.Subscription) > 10 || r.Subscription[0] == '0' {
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
	case "select":
		_, valid := profile.SubscriptionVariant(r.Subscription)
		if !valid || r.Access == "" || !mobileSecret(r.Refresh) || !mobileOperationKey(r.Idempotency) || r.Grant != "" {
			return r, ErrPolicy
		}
	case "subscription_link":
		_, valid := profile.SubscriptionVariant(r.Subscription)
		if !valid || r.Access == "" || r.Refresh != "" || r.Idempotency != "" || r.Grant != "" {
			return r, ErrPolicy
		}
	case "email_resend":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" || !mobileOperationKey(r.Idempotency) {
			return r, ErrPolicy
		}
	case "device_revoke":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" || r.Idempotency != "" || !mobileSecret(r.DeviceID) {
			return r, ErrPolicy
		}
	case "account_info", "devices", "profile", "logout", "subscription", "subscriptions", "billing_plans":
		if r.Access == "" || r.Refresh != "" || r.Grant != "" || r.Subscription != "" || r.Idempotency != "" {
			return r, ErrPolicy
		}
	case "transactions", "balance_pay", "balance_topup_link", "billing_upgrade",
		"referral_info", "referral_list", "account_settings",
		"reset_subscription_link", "consultant_chat":
		if !validV1MobileRequest(r) {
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
	if strings.HasPrefix(operation, "account_close_") && realm != "production" {
		return ErrPolicy
	}
	if (operation == "account_info" || operation == "email_resend" || operation == "register" || operation == "telegram_code" || operation == "google" || operation == "subscription" || operation == "subscriptions" || operation == "account_login" || operation == "select" || operation == "billing_plans" || operation == "billing_quote" || strings.HasPrefix(operation, "checkout_") || isV1MobileOperation(operation)) && realm != "production" {
		return ErrPolicy
	}
	if realm != "lab" && realm != "staging" && realm != "production" {
		return ErrPolicy
	}
	loginRealm := map[string]string{"lab_login": "lab", "staging_login": "staging", "password_login": "production",
		"google_link": "production", "email_password": "production", "password_change": "production",
		"devices": "production", "device_revoke": "production",
		"subscription_link": "production",
		"support_list":      "production", "support_open": "production",
		"support_v2_list":   "production", "support_v2_thread": "production",
		"support_v2_create": "production", "support_v2_reply": "production",
		"support_v2_upload_attachment": "production", "support_v2_download_attachment": "production",
		"tg_start": "production", "tg_poll": "production", "pair_claim": "production", "pair_poll": "production",
		"tg_link_start": "production", "tg_link_poll": "production",
		"tg_link_code": "production", "tg_link_code_status": "production",
		"guest_session": "production", "guest_upgrade": "production", "trial_offer": "production", "trial_activate": "production"}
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
	if strings.HasPrefix(r.Operation, "account_close_") && c.MobileRealm != "production" {
		return result
	}
	if strings.HasPrefix(r.Operation, "support_") && c.MobileRealm != "production" {
		return result
	}
	if strings.HasPrefix(r.Operation, "trial_") && c.MobileRealm != "production" {
		return result
	}
	if strings.HasPrefix(r.Operation, "guest_") && (c.MobileRealm != "production" || r.Operation == "guest_session" && r.guestToken == "") {
		return result
	}
	if _, e := ParseMobile(raw); e != nil || (sign == nil && !(r.Operation == "consultant_chat" && r.Access == "")) || (!direct && len(c.Nodes) == 0) || (len(c.Nodes) > 0 && c.Dial == nil) || c.Roots == nil || c.Validate == nil || len(c.Nodes) > 3 || len(c.Edges) < 1 || len(c.Edges) > 8 {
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
	} else if r.Operation == "account_info" || r.Operation == "devices" || r.Operation == "device_revoke" || r.Operation == "email_resend" || r.Operation == "email_password" || r.Operation == "password_change" || r.Operation == "register" || r.Operation == "telegram_code" || r.Operation == "google" || r.Operation == "google_link" || strings.HasPrefix(r.Operation, "tg_") || r.Operation == "password_login" || r.Operation == "select" || r.Operation == "billing_plans" || r.Operation == "billing_quote" || strings.HasPrefix(r.Operation, "checkout_") || strings.HasPrefix(r.Operation, "pair_") || isV1MobileOperation(r.Operation) {
		return result // Production requires an explicitly selected realm.
	}
	overallTimeout := 20 * time.Second
	attemptTimeout := 8 * time.Second
	if r.Operation == "support_v2_upload_attachment" || r.Operation == "support_v2_download_attachment" {
		overallTimeout = 35 * time.Second
		attemptTimeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, overallTimeout)
	defer cancel()
	result.Code = "FETCH_UNAVAILABLE"
	count := 0
	nodes := append([]profile.Endpoint(nil), c.Nodes...)
	if direct {
		// An internal empty endpoint represents direct HTTPS, never a supplied VPN node.
		nodes = append([]profile.Endpoint{{}}, nodes...)
	}
	totalTargets := 0
	for _, edge := range c.Edges {
		totalTargets += min(len(edge.Addresses), 4)
	}
	totalTargets *= len(nodes)
	singleTargetRetried := false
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
					attempt, stop := context.WithTimeout(ctx, attemptTimeout)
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
					result.Attempts = append(result.Attempts, Attempt{NodeID: node.ID, EdgeID: edge.ID, Code: code})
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
					if code == "FETCH_DEADLINE" && totalTargets == 1 && !singleTargetRetried && ctx.Err() == nil {
						singleTargetRetried = true
						challenge--
						continue
					}
					if code == "TELEGRAM_AUTH_EXPIRED" || code == "TELEGRAM_AUTH_UNAVAILABLE" || code == "TELEGRAM_LINK_CONFLICT" || strings.HasPrefix(code, "PAIRING_") || strings.HasPrefix(code, "TRIAL_") || strings.HasPrefix(code, "ACCOUNT_CLOSURE_") || strings.HasPrefix(code, "SUPPORT_") {
						result.Code, result.HTTPStatus = code, status
						return result
					}
					authoritative := code == "AUTH_REQUIRED" || code == "ACCESS_DENIED" || code == "SESSION_REAUTH_REQUIRED" || code == "SESSION_OPERATION_CONFLICT" || code == "SESSION_LOGIN_UNSUPPORTED" || code == "FETCH_POLICY_REJECTED" || code == "INSUFFICIENT_BALANCE" || code == "FREE_UPGRADE_UNAVAILABLE" || code == "IDEMPOTENCY_CONFLICT" || strings.HasPrefix(code, "REGISTRATION_") || strings.HasPrefix(code, "BILLING_") || strings.HasPrefix(code, "GOOGLE_") || strings.HasPrefix(code, "GUEST_") || strings.HasPrefix(code, "EMAIL_PASSWORD_") || strings.HasPrefix(code, "PASSWORD_CHANGE_")
					if ((status == 400 || status == 401 || status == 403 || status == 409) && authoritative) || strings.HasPrefix(code, "CHECKOUT_") || status == 429 || code == "DEVICE_PROOF_FAILED" || code == "GOOGLE_UNAVAILABLE" {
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
	path := map[string]string{"billing_plans": "/api/m/v1/billing/plans", "billing_quote": "/api/m/v1/billing/quote", "lab_login": "/api/m/v1/auth/session", "staging_login": "/api/m/v1/auth/session", "password_login": "/api/m/v1/auth/session", "account_login": "/api/m/v1/auth/session", "select": "/api/m/v1/auth/select", "refresh": "/api/m/v1/auth/refresh", "profile": "/api/m/v1/profile", "subscription": "/api/m/v1/subscription", "subscriptions": "/api/m/v1/subscriptions", "logout": "/api/m/v1/auth/logout"}[r.Operation]
	if strings.HasPrefix(r.Operation, "checkout_") {
		path = "/api/m/v1/billing/" + strings.ReplaceAll(r.Operation, "_", "-")
	}
	if r.Operation == "register" {
		path = "/api/m/v1/auth/register"
	}
	if r.Operation == "telegram_code" || r.Operation == "google" {
		path = "/api/m/v1/auth/session"
	}
	if r.Operation == "google_link" {
		path = "/api/m/v1/account/link/google"
	}
	if r.Operation == "tg_start" {
		path = "/api/m/v1/auth/tg/start"
	}
	if r.Operation == "tg_poll" {
		path = "/api/m/v1/auth/tg/poll"
	}
	if strings.HasPrefix(r.Operation, "tg_link_") {
		path = "/api/m/v1/account/link/telegram/" + strings.TrimPrefix(r.Operation, "tg_link_")
	}
	if r.Operation == "tg_link_code_status" {
		path = "/api/m/v1/account/link/telegram/code/status"
	}
	if r.Operation == "pair_claim" {
		path = "/api/m/v1/auth/pair/claim"
	}
	if r.Operation == "pair_poll" {
		path = "/api/m/v1/auth/pair/poll"
	}
	if r.Operation == "account_info" {
		path = "/api/m/v1/account"
	}
	if r.Operation == "devices" || r.Operation == "device_revoke" {
		path = "/api/m/v1/account/devices"
	}
	if r.Operation == "email_resend" {
		path = "/api/m/v1/auth/email-resend"
	}
	if r.Operation == "email_password" {
		path = "/api/m/v1/account/email-password"
	}
	method := http.MethodPost
	var body []byte
	switch r.Operation {
	case "account_close_tg_start":
		path = "/api/m/v1/account/close/telegram/start"
		body, _ = json.Marshal(map[string]string{"code_challenge": r.CodeChallenge, "device_name": r.DeviceName})
	case "account_close_tg_poll":
		path = "/api/m/v1/account/close/telegram/poll"
		body, _ = json.Marshal(map[string]string{"request_id": r.RequestID, "code_verifier": r.CodeVerifier})
	case "account_close_password", "account_close_google", "account_close_telegram":
		path = "/api/m/v1/account/close"
		fields := map[string]string{"confirmation": r.Confirmation}
		switch r.Operation {
		case "account_close_password":
			fields["current_password"] = r.CurrentPassword
		case "account_close_google":
			fields["id_token"] = r.GoogleIDToken
		case "account_close_telegram":
			fields["request_id"], fields["code_verifier"] = r.RequestID, r.CodeVerifier
		}
		body, _ = json.Marshal(fields)
	case "support_list":
		method, path = http.MethodGet, SupportPath
	case "support_open":
		path = SupportPath
		body, _ = json.Marshal(map[string]string{"subject": r.Subject, "message": r.Message})
	case "support_v2_list":
		method, path = http.MethodGet, SupportV2TicketsPath
	case "support_v2_thread":
		method, path = http.MethodGet, supportV2TicketPath(r.TicketID)
	case "support_v2_create":
		path = SupportV2TicketsPath
		atts := r.AttachmentIDs
		if atts == nil {
			atts = []string{}
		}
		body, _ = json.Marshal(map[string]any{"subject": r.Subject, "message": r.Message, "attachment_ids": atts})
	case "support_v2_reply":
		path = supportV2MessagesPath(r.TicketID)
		atts := r.AttachmentIDs
		if atts == nil {
			atts = []string{}
		}
		body, _ = json.Marshal(map[string]any{"message": r.Message, "attachment_ids": atts})
	case "support_v2_upload_attachment":
		path = SupportV2AttachmentsPath
		var readErr error
		body, readErr = readSupportUploadFile(r.UploadPath, r.ContentType)
		if readErr != nil {
			return nil, 0, 0, "", "SUPPORT_ATTACHMENT_INVALID"
		}
	case "support_v2_download_attachment":
		method, path = http.MethodGet, supportV2AttachmentPath(r.AttachmentID)
	case "trial_offer", "trial_activate":
		path = "/api/m/v1/billing/trial"
		if r.Operation == "trial_offer" {
			method = http.MethodGet
		} else {
			body = append([]byte(nil), r.TrialOffer...)
		}
	case "guest_session":
		path = "/api/m/v1/guest/session"
		body, _ = json.Marshal(map[string]string{"sub_token": r.guestToken})
	case "guest_upgrade":
		path = "/api/m/v1/guest/upgrade"
		body, _ = json.Marshal(map[string]string{"refresh_token": r.Refresh, "guest_refresh_token": r.GuestRefresh})
	case "pair_claim":
		body, _ = json.Marshal(map[string]string{"credential": r.PairCredential, "mode": r.PairMode, "claim_key": r.ClaimKey, "device_name": r.DeviceName})
	case "pair_poll":
		body, _ = json.Marshal(map[string]string{"request_id": r.RequestID, "claim_key": r.ClaimKey})
	case "tg_start", "tg_link_start":
		body, _ = json.Marshal(map[string]string{"code_challenge": r.CodeChallenge, "device_name": r.DeviceName})
	case "tg_poll", "tg_link_poll":
		body, _ = json.Marshal(map[string]string{"request_id": r.RequestID, "code_verifier": r.CodeVerifier})
	case "tg_link_code":
		body, _ = json.Marshal(map[string]any{"code": r.TelegramCode, "confirm_merge": true})
	case "tg_link_code_status":
		body, _ = json.Marshal(map[string]string{"operation_key": r.RequestID})
	case "google":
		body, _ = json.Marshal(map[string]string{"method": "google", "id_token": r.GoogleIDToken})
	case "google_link":
		body, _ = json.Marshal(map[string]string{"id_token": r.GoogleIDToken})
	case "telegram_code":
		body, _ = json.Marshal(map[string]string{"method": "telegram_code", "code": r.TelegramCode, "device_name": r.DeviceName})
	case "password_change":
		path = "/api/m/v1/account/password"
		body, _ = json.Marshal(map[string]string{"current_password": r.CurrentPassword, "new_password": r.NewPassword})
	case "device_revoke":
		path += "/revoke"
		body, _ = json.Marshal(map[string]string{"device_id": r.DeviceID})
	case "register", "email_password":
		credentials := map[string]string{"email": r.Email, "password": r.Password}
		if r.ReferralCode != "" {
			credentials["referral_code"] = r.ReferralCode
		}
		body, _ = json.Marshal(credentials)
	case "checkout_link":
		body, _ = json.Marshal(map[string]string{"quote_id": r.QuoteID})
	case "checkout_status", "checkout_resume":
		body, _ = json.Marshal(map[string]string{"checkout_id": r.CheckoutID})
	case "billing_quote":
		var target any
		if r.Subscription != "" {
			target = r.Subscription
		}
		body, _ = json.Marshal(map[string]any{"plan_id": r.Plan, "payment_method": r.PaymentMethod, "catalog_revision": r.CatalogRevision, "subscription_id": target})
	case "staging_login", "password_login", "account_login":
		credentials := map[string]string{"email": r.Email, "password": r.Password}
		if r.Operation == "account_login" {
			credentials["mode"] = "account"
		}
		if r.Subscription != "" {
			credentials["subscription_id"] = r.Subscription
		}
		body, _ = json.Marshal(credentials)
	case "lab_login":
		body, _ = json.Marshal(map[string]string{"grant": r.Grant, "subscription_id": r.Subscription})
	case "refresh":
		body, _ = json.Marshal(map[string]string{"refresh_token": r.Refresh})
	case "select":
		body, _ = json.Marshal(map[string]string{"refresh_token": r.Refresh, "subscription_id": r.Subscription})
	case "logout", "email_resend":
		body = []byte("{}")
	case "subscription_link":
		method, path = http.MethodGet, "/api/m/v1/subscription/link"
	case "transactions":
		method, path = http.MethodGet, TransactionsPath
	case "balance_pay":
		path = BalancePayPath
		var target any
		if r.Subscription != "" {
			target = r.Subscription
		}
		body, _ = json.Marshal(map[string]any{
			"plan_id":          r.Plan,
			"subscription_id":  target,
			"catalog_revision": r.CatalogRevision,
		})
	case "balance_topup_link":
		path = BalanceTopupLinkPath
		body, _ = json.Marshal(map[string]any{
			"amount_minor":   r.AmountMinor,
			"currency":       r.Currency,
			"payment_method": r.PaymentMethod,
		})
	case "billing_upgrade":
		path = BillingUpgradePath
		body, _ = json.Marshal(map[string]any{
			"subscription_id": r.Subscription,
			"plan_id":         r.Plan,
		})
	case "referral_info":
		method, path = http.MethodGet, ReferralInfoPath
	case "referral_list":
		method, path = http.MethodGet, ReferralListPath
	case "account_settings":
		method, path = http.MethodPatch, AccountSettingsPath
		body, _ = json.Marshal(map[string]string{"preferred_currency": r.Currency})
	case "reset_subscription_link":
		path = resetSubscriptionLinkPath(r.Subscription)
		body, _ = json.Marshal(map[string]bool{"confirm": r.Confirm})
	case "consultant_chat":
		path = ConsultantChatPath
		body, _ = json.Marshal(map[string]string{
			"session_id": r.SessionID,
			"message":    r.Message,
			"lang":       r.Lang,
		})
	case "account_info", "devices", "profile", "subscription", "subscriptions", "billing_plans":
		method = http.MethodGet
	}
	defer clear(body)
	target := "https://" + edge.ServerName + path
	anonymousConsultant := r.Operation == "consultant_chat" && r.Access == ""
	var proof string
	if !anonymousConsultant {
		var e error
		proof, e = sign(method, target, r.Access, nonce)
		if e != nil || len(proof) > 8192 || len(proof) == 0 {
			return nil, 0, 0, "", "DEVICE_PROOF_FAILED"
		}
		for _, ch := range proof {
			if ch < 33 || ch > 126 {
				return nil, 0, 0, "", "DEVICE_PROOF_FAILED"
			}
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
	if r.Operation == "support_v2_download_attachment" {
		req.Header.Set("Accept", "image/jpeg, image/png, image/webp")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	req.Header.Set("Accept-Encoding", "identity")
	if !anonymousConsultant {
		req.Header.Set("DPoP", proof)
	}
	if r.Operation == "account_info" {
		req.Header.Set("X-Netode-Password-Change", "1")
		req.Header.Set("X-Netode-Account-Links", "1")
	}
	if r.Operation == "profile" {
		if r.EngineName != "" {
			req.Header.Set("X-Netode-Engine", r.EngineName)
		}
		if r.EngineCaps != "" {
			req.Header.Set("X-Netode-Engine-Caps", r.EngineCaps)
		}
	}
	if r.DeviceModel != "" {
		req.Header.Set("X-Netode-Device-Model", base64.RawURLEncoding.EncodeToString([]byte(r.DeviceModel)))
	}
	if r.AppVersion != "" {
		req.Header.Set("X-Netode-App-Version", base64.RawURLEncoding.EncodeToString([]byte(r.AppVersion)))
	}
	if method == http.MethodPost || method == http.MethodPatch {
		if r.Operation == "support_v2_upload_attachment" {
			req.Header.Set("Content-Type", r.ContentType)
		} else {
			req.Header.Set("Content-Type", "application/json")
		}
		if r.Idempotency != "" {
			req.Header.Set("Idempotency-Key", r.Idempotency)
		}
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
	if strings.HasPrefix(r.Operation, "support_") {
		limit = supportLimit
	}
	if r.Operation == "support_v2_list" || r.Operation == "support_v2_thread" || r.Operation == "support_v2_create" || r.Operation == "support_v2_reply" {
		limit = supportV2ThreadLimit
	}
	if r.Operation == "support_v2_download_attachment" && res.StatusCode == http.StatusOK {
		limit = supportV2DownloadLimit
	}
	if r.Operation == "devices" || r.Operation == "device_revoke" || r.Operation == "referral_list" || r.Operation == "consultant_chat" {
		limit = 32768
	}
	if r.Operation == "transactions" {
		limit = 65536
	}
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
	expectedStatus := http.StatusOK
	if accountCloseSubmit(r.Operation) {
		expectedStatus = http.StatusAccepted
	}
	if res.StatusCode == expectedStatus {
		noStore := false
		for _, value := range res.Header.Values("Cache-Control") {
			for _, token := range strings.Split(value, ",") {
				if strings.EqualFold(strings.TrimSpace(token), "no-store") {
					noStore = true
				}
			}
		}
		media, _, mediaError := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if r.Operation == "support_v2_download_attachment" {
			nosniff := strings.EqualFold(strings.TrimSpace(res.Header.Get("X-Content-Type-Options")), "nosniff")
			if !noStore || !nosniff || mediaError != nil || !ValidSupportMediaContentType(media) ||
				len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) > 1 {
				clear(data)
				return nil, res.StatusCode, 0, "", "FETCH_RESPONSE_REJECTED"
			}
			return data, res.StatusCode, 0, "", "OK"
		}
		if !noStore || mediaError != nil || media != "application/json" || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) > 1 {
			clear(data)
			return nil, res.StatusCode, 0, "", "FETCH_RESPONSE_REJECTED"
		}
		return data, res.StatusCode, 0, "", "OK"
	}
	defer clear(data)
	code := "FETCH_HTTP_FAILED"
	retry := 0
	if res.StatusCode == 400 || res.StatusCode == 401 || res.StatusCode == 403 || res.StatusCode == 404 || res.StatusCode == 409 ||
		((r.Operation == "google" || r.Operation == "google_link" || r.Operation == "email_password" || r.Operation == "password_change") && res.StatusCode == 503) ||
		(strings.HasPrefix(r.Operation, "tg_") && (res.StatusCode == 410 || res.StatusCode == 503)) ||
		(strings.HasPrefix(r.Operation, "pair_") && res.StatusCode == 503) ||
		(strings.HasPrefix(r.Operation, "account_close_") && (res.StatusCode == 410 || res.StatusCode == 503)) ||
		(isSupportV2Operation(r.Operation) && (res.StatusCode == 410 || res.StatusCode == 413 || res.StatusCode == 415 || res.StatusCode == 503)) {
		var failure struct {
			V     int    `json:"v"`
			Error string `json:"error"`
		}
		if envelope.DecodeStrict(data, &failure) == nil && envelope.ExactMembers(data, "v", "error") == nil && failure.V == 1 {
			if isSupportV2Operation(r.Operation) {
				statuses := map[string]struct {
					status int
					code   string
				}{
					"ticket_not_found":       {404, "SUPPORT_TICKET_NOT_FOUND"},
					"attachment_not_found":   {404, "SUPPORT_ATTACHMENT_NOT_FOUND"},
					"attachment_expired":     {410, "SUPPORT_ATTACHMENT_EXPIRED"},
					"ticket_closed":          {409, "SUPPORT_TICKET_CLOSED"},
					"invalid_attachment":     {400, "SUPPORT_ATTACHMENT_INVALID"},
					"attachment_too_large":   {413, "SUPPORT_ATTACHMENT_TOO_LARGE"},
					"unsupported_media_type": {415, "SUPPORT_ATTACHMENT_UNSUPPORTED"},
					"support_unavailable":    {503, "SUPPORT_UNAVAILABLE"},
				}
				if mapped, ok := statuses[failure.Error]; ok && mapped.status == res.StatusCode {
					return nil, res.StatusCode, 0, "", mapped.code
				}
			}
			if strings.HasPrefix(r.Operation, "account_close_") {
				statuses := map[string]int{
					"account_closure_incorrect_password": 409, "account_closure_reauth_unavailable": 409,
					"account_closure_unavailable": 503, "account_closure_busy": 503,
					"google_unavailable": 503, "telegram_auth_unavailable": 503,
					"telegram_auth_expired": 410, "invalid_credentials": 401,
				}
				if statuses[failure.Error] == res.StatusCode {
					return nil, res.StatusCode, 0, "", "ACCOUNT_CLOSURE_" + strings.ToUpper(strings.TrimPrefix(failure.Error, "account_closure_"))
				}
			}
			if strings.HasPrefix(r.Operation, "pair_") {
				if res.StatusCode == 401 && failure.Error == "pairing_invalid" {
					return nil, res.StatusCode, 0, "", "PAIRING_INVALID"
				}
				if res.StatusCode == 503 && failure.Error == "pairing_unavailable" {
					return nil, res.StatusCode, 0, "", "PAIRING_UNAVAILABLE"
				}
			}
			if strings.HasPrefix(r.Operation, "tg_") {
				if r.Operation == "tg_link_poll" && res.StatusCode == 409 && failure.Error == "telegram_link_conflict" {
					return nil, res.StatusCode, 0, "", "TELEGRAM_LINK_CONFLICT"
				}
				if res.StatusCode == 410 && failure.Error == "telegram_auth_expired" {
					return nil, res.StatusCode, 0, "", "TELEGRAM_AUTH_EXPIRED"
				}
				if res.StatusCode == 503 && (failure.Error == "telegram_auth_unavailable" || failure.Error == "telegram_link_unavailable" ||
					failure.Error == "telegram_code_link_unavailable") {
					return nil, res.StatusCode, 0, "", "TELEGRAM_AUTH_UNAVAILABLE"
				}
			}
			if r.Operation == "google" && res.StatusCode == 409 && failure.Error == "google_email_conflict" {
				return nil, res.StatusCode, 0, "", "GOOGLE_EMAIL_CONFLICT"
			}
			if r.Operation == "google_link" && res.StatusCode == 409 && failure.Error == "google_link_conflict" {
				return nil, res.StatusCode, 0, "", "GOOGLE_LINK_CONFLICT"
			}
			if (r.Operation == "google" || r.Operation == "google_link") && res.StatusCode == 503 && failure.Error == "google_unavailable" {
				return nil, res.StatusCode, 0, "", "GOOGLE_UNAVAILABLE"
			}
			if failure.Error == "use_dpop_nonce" && res.StatusCode == 401 {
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
			if (failure.Error == "invalid_grant" || failure.Error == "refresh_reuse_detected") && res.StatusCode == 401 {
				return nil, res.StatusCode, 0, "", "SESSION_REAUTH_REQUIRED"
			}
			if res.StatusCode == 400 && failure.Error == "invalid_request" {
				if (r.Operation == "password_login" || r.Operation == "account_login") && r.Subscription == "" {
					return nil, res.StatusCode, 0, "", "SESSION_LOGIN_UNSUPPORTED"
				}
				return nil, res.StatusCode, 0, "", "FETCH_POLICY_REJECTED"
			}
			if res.StatusCode == 401 && (failure.Error == "invalid_credentials" || failure.Error == "invalid_token") {
				return nil, res.StatusCode, 0, "", "AUTH_REQUIRED"
			}
			if res.StatusCode == 401 && failure.Error == "invalid_dpop_proof" {
				return nil, res.StatusCode, 0, "", "DEVICE_PROOF_FAILED"
			}
			if res.StatusCode == 403 && failure.Error == "subscription_inactive" {
				return nil, res.StatusCode, 0, "", "ACCESS_DENIED"
			}
			if r.Operation == "guest_session" && res.StatusCode == 403 {
				switch failure.Error {
				case "subscription_link_invalid":
					return nil, res.StatusCode, 0, "", "GUEST_LINK_INVALID"
				case "guest_device_limit":
					return nil, res.StatusCode, 0, "", "GUEST_DEVICE_LIMIT"
				}
			}
			if r.Operation == "guest_upgrade" && res.StatusCode == 409 && failure.Error == "guest_owner_mismatch" {
				return nil, res.StatusCode, 0, "", "GUEST_OWNER_MISMATCH"
			}
			if strings.HasPrefix(r.Operation, "trial_") {
				statuses := map[string]int{"trial_verification_required": 403, "trial_already_used": 409,
					"trial_offer_changed": 409, "trial_provisioning_failed": 503, "trial_unavailable": 503,
					"trial_pending": 409, "trial_request_expired": 409}
				if statuses[failure.Error] == res.StatusCode {
					return nil, res.StatusCode, 0, "", strings.ToUpper(failure.Error)
				}
			}
			if res.StatusCode == 409 && failure.Error == "operation_conflict" {
				return nil, res.StatusCode, 0, "", "SESSION_OPERATION_CONFLICT"
			}
			if r.Operation == "email_password" {
				if res.StatusCode == 503 && failure.Error == "email_password_unavailable" {
					return nil, res.StatusCode, 0, "", "REGISTRATION_EMAIL_UNAVAILABLE"
				}
				if res.StatusCode == 409 && (failure.Error == "email_password_not_eligible" || failure.Error == "email_password_already_pending") {
					return nil, res.StatusCode, 0, "", strings.ToUpper(failure.Error)
				}
			}
			if r.Operation == "password_change" {
				statuses := map[string]int{"password_change_incorrect": 409, "password_change_not_eligible": 409,
					"password_change_unavailable": 503, "password_change_busy": 503}
				if statuses[failure.Error] == res.StatusCode {
					return nil, res.StatusCode, 0, "", strings.ToUpper(failure.Error)
				}
			}
			if res.StatusCode == 409 && (r.Operation == "register" || r.Operation == "email_password") {
				if failure.Error == "registration_email_unavailable" {
					return nil, res.StatusCode, 0, "", "REGISTRATION_EMAIL_UNAVAILABLE"
				}
				if failure.Error == "registration_reauthenticate" {
					return nil, res.StatusCode, 0, "", "REGISTRATION_REAUTHENTICATE"
				}
			}
			if (res.StatusCode == 409 || res.StatusCode == 404) && strings.HasPrefix(r.Operation, "checkout_") {
				known := map[string]string{"checkout_link_unavailable": "CHECKOUT_LINK_UNAVAILABLE", "checkout_pending": "CHECKOUT_PENDING", "checkout_not_found": "CHECKOUT_NOT_FOUND", "billing_quote_changed": "BILLING_QUOTE_CHANGED", "billing_method_unavailable": "BILLING_METHOD_UNAVAILABLE"}
				if name := known[failure.Error]; name != "" {
					return nil, res.StatusCode, 0, "", name
				}
			}
			if res.StatusCode == 409 && r.Operation == "billing_quote" {
				known := map[string]string{"billing_quote_changed": "BILLING_QUOTE_CHANGED", "billing_method_unavailable": "BILLING_METHOD_UNAVAILABLE", "billing_target_unavailable": "BILLING_TARGET_UNAVAILABLE", "billing_target_required": "BILLING_TARGET_REQUIRED"}
				if name := known[failure.Error]; name != "" {
					return nil, res.StatusCode, 0, "", name
				}
			}
			if res.StatusCode == 409 && (r.Operation == "balance_pay" || r.Operation == "billing_upgrade" || r.Operation == "balance_topup_link" || r.Operation == "reset_subscription_link") {
				known := map[string]string{
					"billing_quote_changed":      "BILLING_QUOTE_CHANGED",
					"insufficient_balance":       "INSUFFICIENT_BALANCE",
					"billing_target_required":    "BILLING_TARGET_REQUIRED",
					"billing_target_unavailable": "BILLING_TARGET_UNAVAILABLE",
					"free_upgrade_unavailable":   "FREE_UPGRADE_UNAVAILABLE",
					"idempotency_conflict":       "IDEMPOTENCY_CONFLICT",
				}
				if name := known[failure.Error]; name != "" {
					return nil, res.StatusCode, 0, "", name
				}
			}
		}
		// A WAF/proxy may return HTML or another JSON protocol. It cannot
		// discard a pending operation or prevent trying another authorized edge.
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
