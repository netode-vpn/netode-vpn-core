// Package cache implements pure transactions. The platform must execute Apply
// inside the SAME atomic update that reads and writes the encrypted state.
package cache

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/account"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/fetch"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/common/update"
	"strings"
	"time"
)

const MaxStateBytes = 2 * 1024 * 1024
const MaxRequestBytes = 384 * 1024

var ErrState = errors.New("invalid cache state")
var ErrRequest = errors.New("invalid core request")
var ErrMissing = errors.New("profile unavailable")
var ErrClock = errors.New("clock requires synchronization")

type Sample struct {
	Wall    int64 `json:"wall"`
	Elapsed int64 `json:"elapsed"`
	Boot    int64 `json:"boot"`
}
type Clock struct {
	Unix    int64 `json:"unix"`
	Elapsed int64 `json:"elapsed"`
	Boot    int64 `json:"boot"`
	Floor   int64 `json:"floor"`
}
type Accepted struct {
	Raw json.RawMessage `json:"raw"`
	At  int64           `json:"at"`
}
type SavedProfile struct {
	Accepted
	Trust   Accepted `json:"trust"`
	FreshAt int64    `json:"fresh_at"`
}
type State struct {
	V                int                   `json:"v"`
	Clock            Clock                 `json:"clock"`
	Roots            []Accepted            `json:"roots"`
	Delegation       *Accepted             `json:"delegation"`
	Profile          *SavedProfile         `json:"profile"`
	Checkpoints      []envelope.Checkpoint `json:"checkpoints"`
	Recovery         *Recovery             `json:"recovery,omitempty"`
	Bootstrap        *SavedProfile         `json:"bootstrap,omitempty"`
	Selections       []ServerSelection     `json:"selections,omitempty"`
	SessionSelection *SessionSelection     `json:"session_selection,omitempty"`
	RoutingPreset    *SavedProfile         `json:"routing_preset,omitempty"`
	ReviewedPreset   *SavedProfile         `json:"reviewed_routing_preset,omitempty"`
	SelectedPreset   *SavedProfile         `json:"selected_routing_preset,omitempty"`
	UpdateManifest         *SavedProfile        `json:"update_manifest,omitempty"`
	UpdatePolicy           *SavedProfile        `json:"update_policy,omitempty"`
	Pause                  *PauseState          `json:"pause,omitempty"`
	ClassicActiveProfileID string               `json:"classic_active_profile_id,omitempty"`
	ClassicPrefs           []ClassicPreferences `json:"classic_prefs,omitempty"`
	ExpertSettings         *ExpertSettings      `json:"expert_settings,omitempty"`
	Telemetry              *TelemetryState      `json:"telemetry,omitempty"`
	Emergency              *EmergencyState      `json:"emergency,omitempty"`
}

// Local intent, authenticated by the platform store; never supplied by a mirror.
type Recovery struct {
	EndpointID string `json:"endpoint_id"`
	Desired    bool   `json:"desired"`
}
type Request struct {
	V      int             `json:"v"`
	ID     string          `json:"id"`
	Op     string          `json:"op"`
	Params json.RawMessage `json:"params"`
}
type Reply struct {
	V    int    `json:"v"`
	ID   string `json:"id"`
	Code string `json:"code"`
	Data any    `json:"data"`
}
type Result struct {
	State    json.RawMessage `json:"state"`
	Response Reply           `json:"response"`
	Config   string          `json:"config"`
	Node     string          `json:"node"`
}

func ParseRequest(raw []byte) (Request, error) {
	var r Request
	if len(raw) == 0 || len(raw) > MaxRequestBytes || envelope.DecodeStrict(raw, &r) != nil || envelope.ExactMembers(raw, "v", "id", "op", "params") != nil || r.V != 2 || len(r.ID) < 1 || len(r.ID) > 64 {
		return r, ErrRequest
	}
	for _, c := range r.ID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return r, ErrRequest
		}
	}
	switch r.Op {
	case "session_trial_offer":
		if envelope.ExactMembers(r.Params) != nil {
			return r, ErrRequest
		}
	case "session_trial_activate":
		if _, err := account.DecodeTrialLimits(r.Params); err != nil {
			return r, ErrRequest
		}
	case "classic_status", "classic_fallback", "guest_subscription_status", "session_guest_upgrade",
		"session_guest_profile", "session_guest_subscription", "session_guest_discard", "session_guest_cancel":
		if envelope.ExactMembers(r.Params) != nil {
			return r, ErrRequest
		}
	case "classic_refresh", "classic_remove", "classic_rename", "classic_promotion_status", "session_guest_from_classic":
		var p struct {
			ID    string `json:"profile_id"`
			Title string `json:"title,omitempty"`
		}
		fields := []string{"profile_id"}
		if r.Op == "classic_rename" {
			fields = append(fields, "title")
		}
		if envelope.ExactMembers(r.Params, fields...) != nil || envelope.DecodeStrict(r.Params, &p) != nil || !profile.ValidID(p.ID) ||
			(r.Op == "classic_rename" && !profile.ValidLabel(p.Title, 80, false)) {
			return r, ErrRequest
		}
	case "session_guest_session":
		var p struct {
			Source string `json:"source"`
		}
		if envelope.ExactMembers(r.Params, "source") != nil || envelope.DecodeStrict(r.Params, &p) != nil || len(p.Source) < 1 || len(p.Source) > 4096 {
			return r, ErrRequest
		}
	case "classic_import":
		var p struct {
			Source    string `json:"source"`
			AllowHTTP bool   `json:"allow_http"`
		}
		if envelope.ExactMembers(r.Params, "source", "allow_http") != nil || envelope.DecodeStrict(r.Params, &p) != nil || len(p.Source) < 1 || len(p.Source) > 8192 {
			return r, ErrRequest
		}
	case "classic_connect", "classic_server_check":
		var p struct {
			Revision string `json:"revision"`
			Index    *int   `json:"index"`
		}
		if envelope.ExactMembers(r.Params, "revision", "index") != nil || envelope.DecodeStrict(r.Params, &p) != nil ||
			!profile.ValidID(p.Revision) || p.Index == nil || *p.Index < 0 || *p.Index >= MaxClassicServers {
			return r, ErrRequest
		}
	case "session_selection_status":
		if string(r.Params) != "{}" {
			return r, ErrRequest
		}
	case "session_select_subscription":
		var p struct {
			ID string `json:"subscription_id"`
		}
		if envelope.ExactMembers(r.Params, "subscription_id") != nil || envelope.DecodeStrict(r.Params, &p) != nil {
			return r, ErrRequest
		}
		if _, ok := profile.SubscriptionVariant(p.ID); !ok {
			return r, ErrRequest
		}
	case "install_selected_profile":
		var p struct {
			Envelope  json.RawMessage  `json:"envelope"`
			Selection SessionSelection `json:"selection"`
		}
		if envelope.ExactMembers(r.Params, "envelope", "selection") != nil || envelope.DecodeStrict(r.Params, &p) != nil || !validSessionSelection(p.Selection) {
			return r, ErrRequest
		}
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(r.Params, &fields)
		if envelope.ExactMembers(fields["selection"], "operation_tag", "session", "subscription_id") != nil {
			return r, ErrRequest
		}
	case "billing_status", "session_billing_plans", "app_routing_status", "app_routing_apps", "ack_app_routing_notice", "capabilities", "status", "stop", "profile_status", "profile_expiry_status", "server_status", "bootstrap_status", "metadata_status", "metadata_refresh", "metadata_self_test", "maintenance_status", "maintenance_debug_run", "clear_profile", "session_status", "subscriptions_status", "session_subscriptions", "subscription_status", "session_subscription", "session_refresh", "session_retry", "session_profile", "session_logout", "session_abort_login", "session_self_test", "session_staging_self_test", "session_backend_self_test", "routing_preset_status":
		if string(r.Params) != "{}" {
			var p map[string]json.RawMessage
			if json.Unmarshal(r.Params, &p) != nil || p == nil || len(p) != 0 {
				return r, ErrRequest
			}
		}
	case "app_update_status":
		if _, err := update.DecodeTarget(r.Params); err != nil {
			return r, ErrRequest
		}
	case "app_update_policy_status":
		if _, err := update.DecodePolicyTarget(r.Params); err != nil {
			return r, ErrRequest
		}
	case "install_trust", "rotate_root", "install_profile", "install_bootstrap", "install_routing_preset", "install_update_manifest", "install_update_policy":
		if envelope.ExactMembers(r.Params, "envelope") != nil {
			return r, ErrRequest
		}
	case "routing_preset_policy":
		var p map[string]json.RawMessage
		if json.Unmarshal(r.Params, &p) != nil || p == nil || len(p) != 0 {
			return r, ErrRequest
		}
	case "select_routing_preset":
		if _, err := parsePresetSelection(r.Params); err != nil {
			return r, err
		}
	case "review_routing_preset":
		if _, err := parsePresetReview(r.Params); err != nil {
			return r, err
		}
	case "install_metadata":
		if envelope.ExactMembers(r.Params, "bundle") != nil {
			return r, ErrRequest
		}
	case "start":
		if envelope.ExactMembers(r.Params, "endpoint_id") != nil {
			return r, ErrRequest
		}
		var p struct {
			ID string `json:"endpoint_id"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || len(p.ID) < 1 || len(p.ID) > 64 {
			return r, ErrRequest
		}
	case "set_app_routing":
		if !validAppRouting(r.Params) {
			return r, ErrRequest
		}
	case "destination_rules_status", "preview_destination_rule", "add_destination_rule", "remove_destination_rule", "apply_destination_rules":
		if !validDestinationRouting(r.Op, r.Params) {
			return r, ErrRequest
		}
	case "network_settings_status", "set_network_mtu", "set_network_lan", "set_network_lan_proxy", "set_russian_sites_direct", "set_kill_switch_soft", "apply_network_settings":
		if !validNetworkSettings(r.Op, r.Params) {
			return r, ErrRequest
		}
	case "set_server_preferences":
		var p ServerSelection
		if envelope.ExactMembers(r.Params, "mode", "host_id", "country", "favorites", "favorites_only") != nil || envelope.DecodeStrict(r.Params, &p) != nil || !validSelection(p) {
			return r, ErrRequest
		}
	case "server_check":
		withTemporaryAuto := envelope.ExactMembers(r.Params, "connect", "temporary_auto") == nil
		withManual := envelope.ExactMembers(r.Params, "connect", "manual") == nil
		if !withTemporaryAuto && !withManual && envelope.ExactMembers(r.Params, "connect") != nil {
			return r, ErrRequest
		}
		var p struct {
			Connect       *bool `json:"connect"`
			TemporaryAuto *bool `json:"temporary_auto"`
			Manual        *bool `json:"manual"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || p.Connect == nil ||
			withTemporaryAuto && (p.TemporaryAuto == nil || *p.TemporaryAuto && !*p.Connect) ||
			withManual && (p.Manual == nil || *p.Manual && *p.Connect) {
			return r, ErrRequest
		}
	case "fetch":
		if _, err := fetch.ParseParams(r.Params); err != nil {
			return r, ErrRequest
		}
	case "session_billing_quote":
		var p struct {
			Plan         string `json:"plan_id"`
			Method       string `json:"payment_method"`
			Subscription string `json:"subscription_id"`
			Revision     string `json:"catalog_revision"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "plan_id", "payment_method", "subscription_id", "catalog_revision") != nil {
			return r, ErrRequest
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: "billing_quote", Access: "internal-access", Plan: p.Plan, PaymentMethod: p.Method, Subscription: p.Subscription, CatalogRevision: p.Revision})
		if _, err := fetch.ParseMobile(encoded); err != nil {
			return r, ErrRequest
		}
	case "email_verification_self_test", "account_status", "session_account_info", "session_email_resend", "devices_status", "session_devices", "checkout_state", "checkout_open", "session_checkout_create", "session_checkout_resume", "session_checkout_status", "session_google_challenge", "session_google_link_challenge", "session_tg_start", "session_tg_link_start", "app_policy_status":
		if envelope.ExactMembers(r.Params) != nil {
			return r, ErrRequest
		}
	case "session_login":
		var p struct {
			Grant        string `json:"grant"`
			Subscription string `json:"subscription_id"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "grant", "subscription_id") != nil || len(p.Grant) != 43 || len(p.Subscription) < 1 || len(p.Subscription) > 64 {
			return r, ErrRequest
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: "lab_login", Grant: p.Grant, Subscription: p.Subscription, Idempotency: "abcdefghijklmnop"})
		if _, e := fetch.ParseMobile(encoded); e != nil {
			return r, ErrRequest
		}
	case "session_pair_claim":
		var p struct {
			Credential string `json:"credential"`
			Mode       string `json:"mode"`
		}
		if envelope.ExactMembers(r.Params, "credential", "mode") != nil || envelope.DecodeStrict(r.Params, &p) != nil {
			return r, ErrRequest
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: "pair_claim", PairCredential: p.Credential,
			PairMode: p.Mode, ClaimKey: strings.Repeat("A", 43), DeviceName: "Android"})
		defer clear(encoded)
		if _, err := fetch.ParseMobile(encoded); err != nil {
			return r, ErrRequest
		}
	case "session_google", "session_google_link":
		var p struct {
			Token string `json:"id_token"`
			Key   string `json:"operation_key"`
		}
		if envelope.ExactMembers(r.Params, "id_token", "operation_key") != nil || envelope.DecodeStrict(r.Params, &p) != nil {
			return r, ErrRequest
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: "google", GoogleIDToken: p.Token, Idempotency: p.Key})
		defer clear(encoded)
		if _, err := fetch.ParseMobile(encoded); err != nil {
			return r, ErrRequest
		}
	case "session_telegram_code", "session_tg_link_code":
		var p struct {
			Code string `json:"code"`
		}
		if envelope.ExactMembers(r.Params, "code") != nil || envelope.DecodeStrict(r.Params, &p) != nil {
			return r, ErrRequest
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{
			Operation: "telegram_code", TelegramCode: p.Code, DeviceName: "Android", Idempotency: "abcdefghijklmnop",
		})
		defer clear(encoded)
		if _, err := fetch.ParseMobile(encoded); err != nil {
			return r, ErrRequest
		}
	case "session_device_revoke":
		var params struct {
			DeviceID string `json:"device_id"`
		}
		if envelope.ExactMembers(r.Params, "device_id") != nil || envelope.DecodeStrict(r.Params, &params) != nil || !account.DeviceID(params.DeviceID) {
			return r, ErrRequest
		}
	case "session_password_change":
		var p struct {
			Current string `json:"current_password"`
			New     string `json:"new_password"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "current_password", "new_password") != nil {
			return r, ErrRequest
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: "password_change", CurrentPassword: p.Current, NewPassword: p.New,
			Access: "control-session", Idempotency: strings.Repeat("A", 43)})
		defer clear(encoded)
		if _, e := fetch.ParseMobile(encoded); e != nil {
			return r, ErrRequest
		}
	case "session_email_password":
		var p struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "email", "password") != nil {
			return r, ErrRequest
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: "email_password", Email: p.Email, Password: p.Password,
			Access: "control-session", Idempotency: strings.Repeat("A", 43)})
		defer clear(encoded)
		if _, e := fetch.ParseMobile(encoded); e != nil {
			return r, ErrRequest
		}
	case "session_register":
		var p struct {
			Email    string  `json:"email"`
			Password string  `json:"password"`
			Referral *string `json:"referral_code"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "email", "password", "referral_code") != nil || p.Referral == nil {
			return r, ErrRequest
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: "register", Email: p.Email, Password: p.Password, ReferralCode: *p.Referral, Idempotency: "abcdefghijklmnop"})
		if _, e := fetch.ParseMobile(encoded); e != nil {
			return r, ErrRequest
		}
	case "session_staging_login", "session_password_login", "session_account_login":
		var p struct {
			Email        string `json:"email"`
			Password     string `json:"password"`
			Subscription string `json:"subscription_id"`
		}
		exact := envelope.ExactMembers(r.Params, "email", "password", "subscription_id")
		if (r.Op == "session_password_login" || r.Op == "session_account_login") && envelope.ExactMembers(r.Params, "email", "password") == nil {
			exact = nil
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || exact != nil {
			return r, ErrRequest
		}
		if p.Subscription == "" && envelope.ExactMembers(r.Params, "email", "password") != nil {
			return r, ErrRequest
		}
		operation := "staging_login"
		if r.Op == "session_password_login" {
			operation = "password_login"
		}
		if r.Op == "session_account_login" {
			operation = "account_login"
		}
		encoded, _ := json.Marshal(fetch.MobileRequest{Operation: operation, Email: p.Email, Password: p.Password, Subscription: p.Subscription, Idempotency: "abcdefghijklmnop"})
		if _, e := fetch.ParseMobile(encoded); e != nil {
			return r, ErrRequest
		}
	case "session_staging_ca", "session_backend_ca":
		var p struct {
			Certificate string `json:"certificate"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "certificate") != nil || len(p.Certificate) < 64 || len(p.Certificate) > 8192 {
			return r, ErrRequest
		}
	case "session_restart_prepare", "session_restart_verify":
		var p struct {
			Checkpoint string `json:"checkpoint"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil || envelope.ExactMembers(r.Params, "checkpoint") != nil || len(p.Checkpoint) != 32 {
			return r, ErrRequest
		}
		for _, c := range p.Checkpoint {
			if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
				return r, ErrRequest
			}
		}
	case "session_subscription_link":
		var p struct {
			ID string `json:"subscription_id"`
		}
		if envelope.ExactMembers(r.Params, "subscription_id") != nil || envelope.DecodeStrict(r.Params, &p) != nil {
			return r, ErrRequest
		}
		if _, ok := profile.SubscriptionVariant(p.ID); !ok {
			return r, ErrRequest
		}
	case "session_support_list":
		if envelope.ExactMembers(r.Params) != nil {
			return r, ErrRequest
		}
	case "session_support_open":
		var p struct {
			Subject string `json:"subject"`
			Message string `json:"message"`
			Key     string `json:"idempotency_key"`
		}
		if envelope.ExactMembers(r.Params, "subject", "message", "idempotency_key") != nil ||
			envelope.DecodeStrict(r.Params, &p) != nil || !fetch.ValidSupportInput(p.Subject, p.Message, p.Key) {
			return r, ErrRequest
		}
	case "session_support_v2_list":
		if envelope.ExactMembers(r.Params) != nil {
			return r, ErrRequest
		}
	case "session_support_v2_thread":
		var p struct {
			TicketID string `json:"ticket_id"`
		}
		if envelope.ExactMembers(r.Params, "ticket_id") != nil ||
			envelope.DecodeStrict(r.Params, &p) != nil || !fetch.ValidSupportTicketID(p.TicketID) {
			return r, ErrRequest
		}
	case "session_support_v2_create":
		var p struct {
			Subject       string   `json:"subject"`
			Message       string   `json:"message"`
			AttachmentIDs []string `json:"attachment_ids"`
			Key           string   `json:"idempotency_key"`
		}
		if envelope.ExactMembers(r.Params, "subject", "message", "attachment_ids", "idempotency_key") != nil ||
			envelope.DecodeStrict(r.Params, &p) != nil || p.AttachmentIDs == nil ||
			!fetch.ValidSupportV2Create(p.Subject, p.Message, p.AttachmentIDs, p.Key) {
			return r, ErrRequest
		}
	case "session_support_v2_reply":
		var p struct {
			TicketID      string   `json:"ticket_id"`
			Message       string   `json:"message"`
			AttachmentIDs []string `json:"attachment_ids"`
			Key           string   `json:"idempotency_key"`
		}
		if envelope.ExactMembers(r.Params, "ticket_id", "message", "attachment_ids", "idempotency_key") != nil ||
			envelope.DecodeStrict(r.Params, &p) != nil || p.AttachmentIDs == nil ||
			!fetch.ValidSupportV2Reply(p.TicketID, p.Message, p.AttachmentIDs, p.Key) {
			return r, ErrRequest
		}
	case "session_support_v2_upload_attachment":
		var p struct {
			UploadName  string `json:"upload_name"`
			ContentType string `json:"content_type"`
		}
		if envelope.ExactMembers(r.Params, "upload_name", "content_type") != nil ||
			envelope.DecodeStrict(r.Params, &p) != nil ||
			!fetch.ValidSupportUploadName(p.UploadName) || !fetch.ValidSupportMediaContentType(p.ContentType) {
			return r, ErrRequest
		}
	case "session_support_v2_download_attachment":
		var p struct {
			AttachmentID string `json:"attachment_id"`
		}
		if envelope.ExactMembers(r.Params, "attachment_id") != nil ||
			envelope.DecodeStrict(r.Params, &p) != nil || !fetch.ValidSupportAttachmentID(p.AttachmentID) {
			return r, ErrRequest
		}
	case "fetch_status", "cancel_fetch", "session_job_status", "cancel_session", "cancel_server_check",
		"classic_server_status", "cancel_classic_server_check", "subscription_link_take":
		var p struct {
			JobID string `json:"job_id"`
		}
		if envelope.ExactMembers(r.Params, "job_id") != nil || envelope.DecodeStrict(r.Params, &p) != nil || len(p.JobID) < 1 || len(p.JobID) > 64 {
			return r, ErrRequest
		}
		for _, c := range p.JobID {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
				return r, ErrRequest
			}
		}
	default:
		if handled, err := parseV1FrozenRequest(r.Op, r.Params); handled {
			if err != nil {
				return r, err
			}
			return r, nil
		}
		return r, ErrRequest
	}
	return r, nil
}
func now(c Clock, s Sample) (int64, error) {
	if s.Wall <= 0 || s.Wall > 253402300799 || s.Elapsed < 0 || s.Boot < 0 {
		return 0, ErrClock
	}
	if c == (Clock{}) {
		return s.Wall, nil
	}
	if c.Unix <= 0 || c.Unix > 253402300799 || c.Elapsed < 0 || c.Boot < 0 || c.Floor < c.Unix || c.Floor > 253402300799 {
		return 0, ErrClock
	}
	n := s.Wall
	if s.Boot == c.Boot {
		if s.Elapsed < c.Elapsed {
			return 0, ErrClock
		}
		delta := (s.Elapsed - c.Elapsed) / 1000
		if delta > 253402300799-c.Unix {
			return 0, ErrClock
		}
		n = c.Unix + delta
	}
	if n < c.Floor {
		return 0, ErrClock
	}
	return n, nil
}
func advance(c Clock, s Sample, n int64) Clock {
	elapsed := s.Elapsed
	if c.Unix > 0 && c.Boot == s.Boot && s.Elapsed >= c.Elapsed {
		delta := (s.Elapsed - c.Elapsed) / 1000
		if n == c.Unix+delta {
			// Retain fractional milliseconds. Re-anchoring to every sample loses
			// them and frequent status polling can freeze the trusted clock.
			elapsed = c.Elapsed + delta*1000
		}
	}
	return Clock{n, elapsed, s.Boot, n}
}
func read(raw []byte, pin trust.Root) (State, map[uint64]trust.Root, error) {
	s := State{V: 1, Roots: []Accepted{}, Checkpoints: []envelope.Checkpoint{}}
	if len(raw) > MaxStateBytes || pin.Validate() != nil {
		return s, nil, ErrState
	}
	if len(raw) > 0 && (envelope.DecodeStrict(raw, &s) != nil || s.V != 1 || len(s.Roots) > 32 || len(s.Checkpoints) > 32) {
		return s, nil, ErrState
	}
	if s.Recovery != nil && (len(s.Recovery.EndpointID) < 1 || len(s.Recovery.EndpointID) > 64) {
		return s, nil, ErrState
	}
	if len(s.Selections) > 8 || len(s.ClassicPrefs) > 32 {
		return s, nil, ErrState
	}
	for _, cp := range s.ClassicPrefs {
		if !validClassicPreferences(cp) {
			return s, nil, ErrState
		}
	}
	if s.ClassicActiveProfileID != "" && !profile.ValidID(s.ClassicActiveProfileID) {
		return s, nil, ErrState
	}
	if s.ExpertSettings != nil && !validPinnedProtocol(s.ExpertSettings.PinnedProtocol) {
		return s, nil, ErrState
	}
	if s.SessionSelection != nil && (!validSessionSelection(*s.SessionSelection) || s.Profile == nil) {
		return s, nil, ErrState
	}
	selectionKeys := map[string]bool{}
	for _, p := range s.Selections {
		if !validSelection(p) || len(p.ScopeKey) != 64 || selectionKeys[p.ScopeKey] {
			return s, nil, ErrState
		}
		selectionKeys[p.ScopeKey] = true
	}
	roots := map[uint64]trust.Root{pin.Version: pin}
	current := pin
	for _, record := range s.Roots {
		next, e := trust.Rotate(record.Raw, current, time.Unix(record.At, 0))
		if e != nil || record.At <= 0 {
			return s, nil, ErrState
		}
		roots[next.Version] = next
		current = next
	}
	for i, cp := range s.Checkpoints {
		if (cp.Kind != envelope.Profile && cp.Kind != envelope.Bootstrap) || cp.Epoch == 0 || cp.Sequence == 0 || cp.Epoch > envelope.MaxSequence || cp.Sequence > envelope.MaxSequence {
			return s, nil, ErrState
		}
		for j := 0; j < i; j++ {
			if s.Checkpoints[j].Scope == cp.Scope && s.Checkpoints[j].Kind == cp.Kind {
				return s, nil, ErrState
			}
		}
	}
	if s.Delegation != nil {
		if _, _, e := trustAt(*s.Delegation, roots, s.Delegation.At); e != nil {
			return s, nil, ErrState
		}
	}
	return s, roots, nil
}
func trustAt(record Accepted, roots map[uint64]trust.Root, at int64) (trust.Delegation, [32]byte, error) {
	// Root version is a lookup hint only; Verify authenticates the signed payload.
	var w struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(record.Raw, &w) != nil {
		return trust.Delegation{}, [32]byte{}, trust.ErrTrust
	}
	p, e := envelope.DecodeBase64(w.Payload)
	if e != nil {
		return trust.Delegation{}, [32]byte{}, e
	}
	var hint struct {
		RootVersion uint64 `json:"root_version"`
	}
	if json.Unmarshal(p, &hint) != nil {
		return trust.Delegation{}, [32]byte{}, trust.ErrTrust
	}
	r, ok := roots[hint.RootVersion]
	if !ok {
		return trust.Delegation{}, [32]byte{}, trust.ErrTrust
	}
	return trust.Verify(record.Raw, r, time.Unix(at, 0))
}
func verifyProfile(raw []byte, d trust.Delegation, scope envelope.Scope, at int64) (envelope.Object, profile.Bundle, error) {
	o, e := verifyObject(raw, d, scope, at, envelope.Profile)
	if e != nil {
		return o, profile.Bundle{}, e
	}
	b, e := profile.DecodeBundle(o)
	return o, b, e
}
func verifyObject(raw []byte, d trust.Delegation, scope envelope.Scope, at int64, kind string) (envelope.Object, error) {
	var w struct {
		Signatures []struct {
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	}
	if json.Unmarshal(raw, &w) != nil || len(w.Signatures) != 1 {
		return envelope.Object{}, envelope.ErrFormat
	}
	a, e := d.Authority(w.Signatures[0].KeyID, kind)
	if e != nil {
		return envelope.Object{}, e
	}
	return envelope.Verify(raw, a, scope, time.Unix(at, 0))
}
func checkpoint(s State, kind string, scope envelope.Scope) (envelope.Checkpoint, int) {
	for i, c := range s.Checkpoints {
		if c.Scope == scope && c.Kind == kind {
			return c, i
		}
	}
	return envelope.Checkpoint{}, -1
}
func verifiedCached(s State, roots map[uint64]trust.Root, scope envelope.Scope, n int64) (profile.Bundle, error) {
	if s.Profile == nil {
		return profile.Bundle{}, ErrMissing
	}
	saved := s.Profile
	d, _, e := trustAt(saved.Trust, roots, saved.Accepted.At)
	if e != nil {
		return profile.Bundle{}, ErrState
	}
	o, b, e := verifyProfile(saved.Raw, d, scope, saved.At)
	if e != nil {
		return b, e
	}
	cp, _ := checkpoint(s, envelope.Profile, scope)
	if cp != o.Checkpoint() || saved.FreshAt != saved.At || saved.At <= 0 || saved.At > n {
		return b, ErrState
	}
	return b, nil
}
func trustedCached(s State, roots map[uint64]trust.Root, scope envelope.Scope, n int64) (profile.Bundle, error) {
	b, e := verifiedCached(s, roots, scope, n)
	if e != nil {
		return b, e
	}
	if s.Delegation == nil {
		return b, ErrState
	}
	latest, _, e := trustAt(*s.Delegation, roots, s.Delegation.At)
	if e != nil {
		return b, ErrState
	}
	var signed struct {
		Signatures []struct {
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	}
	_ = json.Unmarshal(s.Profile.Raw, &signed)
	for _, id := range latest.Revoked {
		if id == signed.Signatures[0].KeyID {
			return b, trust.ErrTrust
		}
	}
	return b, nil
}

func cached(s State, roots map[uint64]trust.Root, scope envelope.Scope, n int64) (profile.Bundle, error) {
	b, e := trustedCached(s, roots, scope, n)
	if e != nil {
		return b, e
	}
	if n >= b.OfflineUntil || n >= b.EntitlementUntil {
		return b, envelope.ErrTime
	}
	return b, nil
}
func Apply(stateRaw, requestRaw []byte, pin trust.Root, scope envelope.Scope, sample Sample) (Result, error) {
	r, e := ParseRequest(requestRaw)
	if e != nil {
		return Result{}, e
	}
	s, roots, e := read(stateRaw, pin)
	if e != nil {
		return Result{}, e
	}
	n, e := now(s.Clock, sample)
	// Stopping must remain possible with expired access or an untrusted clock.
	// This operation never advances the clock or discards rollback checkpoints.
	if e != nil && r.Op != "stop" {
		return Result{}, e
	}
	result := Result{Response: Reply{2, r.ID, "OK", nil}}
	mutated := false
	var input struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	_ = json.Unmarshal(r.Params, &input)
	current := roots[pin.Version+uint64(len(s.Roots))]
	switch r.Op {
	case "install_metadata":
		var p struct {
			Bundle json.RawMessage `json:"bundle"`
		}
		if envelope.DecodeStrict(r.Params, &p) != nil {
			return Result{}, ErrRequest
		}
		return applyMetadata(stateRaw, p.Bundle, r.ID, pin, scope, sample)
	case "metadata_status":
		status, err := metadataStatus(s, roots, n)
		if err != nil {
			return Result{}, err
		}
		result.Response.Data = status
	case "install_update_manifest":
		changed, err := installUpdateManifest(&s, roots, current.Version, n, input.Envelope)
		if err != nil {
			return Result{}, err
		}
		mutated = changed
		if !changed {
			result.Response.Code = "UNCHANGED"
		}
	case "app_update_status":
		target, _ := update.DecodeTarget(r.Params)
		artifact, err := updateCandidate(s, roots, current.Version, n, target)
		if err != nil {
			return Result{}, err
		}
		result.Response.Data = map[string]any{"available": artifact != nil, "artifact": artifact}
	case "install_update_policy":
		changed, err := installUpdatePolicy(&s, roots, current.Version, n, input.Envelope)
		if err != nil {
			return Result{}, err
		}
		mutated = changed
		if !changed {
			result.Response.Code = "UNCHANGED"
		}
	case "app_update_policy_status":
		target, _ := update.DecodePolicyTarget(r.Params)
		result.Response.Data = criticalUpdateStatus(s, roots, current.Version, n, target)
	case "install_routing_preset":
		changed, err := installRoutingPreset(&s, roots, current.Version, n, input.Envelope)
		if err != nil {
			return Result{}, err
		}
		mutated = changed
		if !changed {
			result.Response.Code = "UNCHANGED"
		}
	case "routing_preset_policy", "select_routing_preset":
		if r.Op == "select_routing_preset" {
			version, _ := parsePresetSelection(r.Params)
			if version == (presetVersion{}) {
				s.SelectedPreset = nil
			} else {
				obj := usablePreset(s, roots, current.Version, n, s.ReviewedPreset)
				cp := obj.Checkpoint()
				if cp.Epoch != version.Epoch || cp.Sequence != version.Sequence {
					return Result{}, envelope.ErrRollback
				}
				s.SelectedPreset = s.ReviewedPreset
			}
			mutated = true
		}
		result.Response.Data = presetPolicy(s, roots, current.Version, n)
	case "routing_preset_status", "review_routing_preset":
		status, err := routingPresetStatus(s, roots, current.Version, n)
		if err != nil {
			return Result{}, err
		}
		if r.Op == "review_routing_preset" {
			review, _ := parsePresetReview(r.Params)
			if !status.Available || review.Epoch != status.Epoch || review.Sequence != status.Sequence {
				return Result{}, envelope.ErrRollback
			}
			s.ReviewedPreset = s.RoutingPreset
			mutated = true
			status.Pending = false
			status.Added = status.Added[:0]
			status.Removed = status.Removed[:0]
		}
		result.Response.Data = status
	case "stop":
		if s.Recovery != nil {
			s.Recovery.Desired = false
		}
	case "rotate_root":
		next, err := trust.Rotate(input.Envelope, current, time.Unix(n, 0))
		if err != nil {
			return Result{}, err
		}
		if len(s.Roots) >= 32 {
			return Result{}, ErrState
		}
		s.Roots = append(s.Roots, Accepted{input.Envelope, n})
		result.Response.Data = map[string]any{"root_version": next.Version}
		mutated = true
	case "install_trust":
		d, digest, err := trust.Verify(input.Envelope, current, time.Unix(n, 0))
		if err != nil {
			return Result{}, err
		}
		if s.Delegation != nil {
			old, oldDigest, err := trustAt(*s.Delegation, roots, s.Delegation.At)
			if err != nil {
				return Result{}, ErrState
			}
			if d.Version < old.Version || d.Version == old.Version && digest != oldDigest {
				return Result{}, envelope.ErrRollback
			}
			if d.Version == old.Version {
				result.Response.Code = "UNCHANGED"
				break
			}
			for _, id := range old.Revoked {
				found := false
				for _, nextID := range d.Revoked {
					if id == nextID {
						found = true
					}
				}
				if !found {
					return Result{}, trust.ErrTrust
				}
			}
		}
		s.Delegation = &Accepted{input.Envelope, n}
		mutated = true
	case "install_profile", "install_selected_profile":
		var receipt *SessionSelection
		if r.Op == "install_selected_profile" {
			var p struct {
				Selection SessionSelection `json:"selection"`
			}
			_ = json.Unmarshal(r.Params, &p)
			if !matchesSessionSelection(p.Selection, scope) {
				return Result{}, ErrRequest
			}
			receipt = &p.Selection
		}
		if s.Delegation == nil {
			return Result{}, trust.ErrTrust
		}
		d, _, err := trustAt(*s.Delegation, roots, n)
		if err != nil || d.RootVersion != current.Version {
			return Result{}, trust.ErrTrust
		}
		o, bundle, err := verifyProfile(input.Envelope, d, scope, n)
		if err != nil {
			return Result{}, err
		}
		cp, index := checkpoint(s, envelope.Profile, scope)
		changed, err := o.Compare(cp)
		if err != nil {
			return Result{}, err
		}
		if !changed && s.Profile != nil {
			oldD, _, err := trustAt(s.Profile.Trust, roots, s.Profile.At)
			if err != nil {
				return Result{}, ErrState
			}
			old, _, err := verifyProfile(s.Profile.Raw, oldD, scope, s.Profile.At)
			if err != nil || old.Checkpoint() != cp {
				return Result{}, ErrState
			}
			result.Response.Code = "UNCHANGED"
			if receipt != nil {
				s.SessionSelection = receipt
				mutated = true
			}
			break
		}
		if !changed {
			return Result{}, envelope.ErrRollback
		}
		if index < 0 {
			if len(s.Checkpoints) >= 32 {
				return Result{}, ErrState
			}
			s.Checkpoints = append(s.Checkpoints, o.Checkpoint())
		} else {
			s.Checkpoints[index] = o.Checkpoint()
		}
		if previous, ok, err := StoredScope(stateRaw, pin); err == nil && ok {
			inheritGuestSelection(&s, previous, scope, bundle)
		}
		s.Profile = &SavedProfile{Accepted{input.Envelope, n}, *s.Delegation, n}
		if receipt != nil {
			s.SessionSelection = receipt
		} else if s.SessionSelection != nil && !matchesSessionSelection(*s.SessionSelection, scope) {
			s.SessionSelection = nil
		}
		if s.Recovery != nil {
			present := false
			for _, endpoint := range bundle.Endpoints {
				if endpoint.ID == s.Recovery.EndpointID {
					present = true
					break
				}
			}
			if !present {
				if selection(s, scope).Mode == "fixed" {
					s.Recovery.Desired = false
				} else {
					s.Recovery.EndpointID = bundle.Endpoints[0].ID
				}
			}
		}
		mutated = true
	case "profile_expiry_status":
		b, err := trustedCached(s, roots, scope, n)
		if err != nil {
			return Result{}, err
		}
		result.Response.Data = map[string]any{
			"entitlement_until": b.EntitlementUntil,
			"observed_at":       n,
			"expired":           n >= b.EntitlementUntil,
			"guest":             strings.HasPrefix(scope.ProfileVariant, "singbox-guest-"),
			"scope_key":         scopeKey(scope),
		}
	case "start", "profile_status", "set_server_preferences":
		b, err := cached(s, roots, scope, n)
		if err != nil {
			return Result{}, err
		}
		ids := []string{}
		for _, endpoint := range b.Endpoints {
			ids = append(ids, endpoint.ID)
		}
		if r.Op == "set_server_preferences" {
			var p ServerSelection
			_ = json.Unmarshal(r.Params, &p)
			p.ScopeKey = scopeKey(scope)
			hosts := map[string]bool{}
			countries := map[string]bool{}
			for _, h := range catalog(b) {
				hosts[h.ID] = true
				countries[h.Country] = true
			}
			if p.HostID != "" && !hosts[p.HostID] || p.Country != "" && !countries[p.Country] {
				return Result{}, ErrRequest
			}
			for _, id := range p.Favorites {
				if !hosts[id] {
					return Result{}, ErrRequest
				}
			}
			index := -1
			for i, old := range s.Selections {
				if old.ScopeKey == p.ScopeKey {
					index = i
					break
				}
			}
			if index < 0 {
				if len(s.Selections) >= 8 {
					s.Selections = s.Selections[1:]
				}
				s.Selections = append(s.Selections, p)
			} else {
				s.Selections[index] = p
			}
			mutated = true
		}
		var selected any
		desired := false
		if s.Recovery != nil {
			selected = s.Recovery.EndpointID
			desired = s.Recovery.Desired
		}
		result.Response.Data = map[string]any{"endpoint_ids": ids, "offline_until": b.OfflineUntil, "refresh_due": n >= b.RefreshAfter, "fresh_at": s.Profile.FreshAt, "recovery_endpoint": selected, "recovery_desired": desired}
		result.Response.Data.(map[string]any)["hosts"] = catalog(b)
		result.Response.Data.(map[string]any)["selection"] = selection(s, scope)
		if r.Op == "start" {
			var p struct {
				ID string `json:"endpoint_id"`
			}
			_ = json.Unmarshal(r.Params, &p)
			result.Config, result.Node, err = b.Compose(p.ID, time.Unix(n, 0))
			if err != nil {
				return Result{}, err
			}
			s.Recovery = &Recovery{p.ID, true}
			mutated = true
		}
	case "clear_profile":
		s.Profile = nil
		s.SessionSelection = nil
		s.Recovery = nil
		mutated = true
	case "session_selection_status":
		var receipt any
		if s.SessionSelection != nil {
			stored, ok, err := StoredScope(stateRaw, pin)
			if err != nil || !ok || !matchesSessionSelection(*s.SessionSelection, stored) {
				return Result{}, ErrState
			}
			receipt = s.SessionSelection
		}
		result.Response.Data = map[string]any{"selection": receipt}
	case "install_bootstrap":
		if s.Delegation == nil {
			return Result{}, trust.ErrTrust
		}
		d, _, err := trustAt(*s.Delegation, roots, n)
		if err != nil || d.RootVersion != current.Version {
			return Result{}, trust.ErrTrust
		}
		o, err := verifyObject(input.Envelope, d, envelope.Scope{}, n, envelope.Bootstrap)
		if err != nil {
			return Result{}, err
		}
		manifest, err := fetch.DecodeManifest(o)
		if err != nil {
			return Result{}, err
		}
		digest, err := fetch.IdentityDigest(manifest)
		if err != nil || d.APIIdentityDigest == "" || digest != d.APIIdentityDigest {
			return Result{}, trust.ErrTrust
		}
		cp, index := checkpoint(s, envelope.Bootstrap, envelope.Scope{})
		changed, err := o.Compare(cp)
		if err != nil {
			return Result{}, err
		}
		if !changed {
			if s.Bootstrap == nil || s.Bootstrap.FreshAt != s.Bootstrap.At {
				return Result{}, ErrState
			}
			old, err := cachedBootstrap(s, roots, n)
			if err != nil || len(old.Edges) == 0 {
				return Result{}, ErrState
			}
			result.Response.Code = "UNCHANGED"
			break
		}
		if index < 0 {
			if len(s.Checkpoints) >= 32 {
				return Result{}, ErrState
			}
			s.Checkpoints = append(s.Checkpoints, o.Checkpoint())
		} else {
			s.Checkpoints[index] = o.Checkpoint()
		}
		s.Bootstrap = &SavedProfile{Accepted{input.Envelope, n}, *s.Delegation, n}
		mutated = true
	case "bootstrap_status":
		m, err := cachedBootstrap(s, roots, n)
		if err != nil {
			return Result{}, err
		}
		ids := []string{}
		for _, edge := range m.Edges {
			ids = append(ids, edge.ID)
		}
		result.Response.Data = map[string]any{"edge_ids": ids, "fresh_at": s.Bootstrap.FreshAt}
	default:
		if handled, changed, data, err := applyV1FrozenRequest(&s, roots, current, r, n); handled {
			if err != nil {
				return Result{}, err
			}
			mutated = changed
			result.Response.Data = data
		} else {
			return Result{}, ErrRequest
		}
	}
	if mutated {
		s.Clock = advance(s.Clock, sample, n)
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > MaxStateBytes {
		return Result{}, ErrState
	}
	result.State = raw
	return result, nil
}
func Code(err error) string {
	switch {
	case errors.Is(err, ErrClock):
		return "CLOCK_REQUIRES_SYNC"
	case errors.Is(err, ErrMissing):
		return "NO_SAVED_PROFILE"
	case errors.Is(err, envelope.ErrRollback):
		return "ROLLBACK_REJECTED"
	case errors.Is(err, envelope.ErrTime):
		return "PROFILE_TIME_INVALID"
	case errors.Is(err, trust.ErrTrust):
		return "TRUST_REJECTED"
	case errors.Is(err, envelope.ErrSignature):
		return "SIGNATURE_REJECTED"
	case errors.Is(err, envelope.ErrScope):
		return "SCOPE_REJECTED"
	case errors.Is(err, ErrState):
		return "CACHE_INVALID"
	case errors.Is(err, fetch.ErrPolicy):
		return "FETCH_POLICY_REJECTED"
	case errors.Is(err, trust.ErrEmergencyInvalid):
		return "EMERGENCY_CODE_INVALID"
	case errors.Is(err, trust.ErrEmergencyExpired):
		return "EMERGENCY_CODE_EXPIRED"
	case errors.Is(err, trust.ErrEmergencySignature):
		return "EMERGENCY_CODE_SIGNATURE_FAILED"
	case errors.Is(err, ErrTelemetryDisabled):
		return "TELEMETRY_DISABLED"
	default:
		return "INVALID_REQUEST"
	}
}

// ScopeTag is authenticated as AAD by the platform serializer. The digest binds
// every checkpoint scope without writing account aliases in a plaintext header.
func ScopeTag(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		sum := sha256.Sum256([]byte("netode-empty-state-v1"))
		return sum[:], nil
	}
	var s State
	if len(raw) > MaxStateBytes || envelope.DecodeStrict(raw, &s) != nil || s.V != 1 {
		return nil, ErrState
	}
	scopes := []envelope.Scope{}
	for _, c := range s.Checkpoints {
		scopes = append(scopes, c.Scope)
	}
	encoded, _ := json.Marshal(scopes)
	sum := sha256.Sum256(encoded)
	return sum[:], nil
}
