package cache

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/engine"
)

const MaxClassicServers = 256

var (
	ErrTelemetryDisabled = errors.New("TELEMETRY_DISABLED")
	uuidV4Pattern        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)
)

type PauseState struct {
	PauseUntil int64 `json:"pause_until"`
}

type ClassicPreferences struct {
	ProfileID     string `json:"profile_id"`
	Mode          string `json:"mode"` // "auto" | "fixed" | "last"
	SelectedIndex int    `json:"selected_index"`
	Country       string `json:"country"`
	Favorites     []int  `json:"favorites"`
	FavoritesOnly bool   `json:"favorites_only"`
}

type ExpertSettings struct {
	ExpertMode      bool   `json:"expert_mode"`
	PreferTCPMobile bool   `json:"prefer_tcp_mobile"`
	PinnedHostID    string `json:"pinned_host_id"`
	PinnedProtocol  string `json:"pinned_protocol"`
	ActiveProtocol  string `json:"active_protocol"`
}

type TelemetryState struct {
	OptIn           bool  `json:"opt_in"`
	Prompted        bool  `json:"prompted"`
	LastSubmittedAt int64 `json:"last_submitted_at"`
}

type EmergencyState struct {
	Epoch     uint64                `json:"epoch"`
	Sequence  uint64                `json:"seq"`
	ExpiresAt int64                 `json:"expires_at"`
	AppliedAt int64                 `json:"applied_at"`
	Edges     []trust.EmergencyEdge `json:"edges"`
}

func validClassicPreferences(p ClassicPreferences) bool {
	if !profile.ValidID(p.ProfileID) {
		return false
	}
	if p.Mode != "auto" && p.Mode != "fixed" && p.Mode != "last" {
		return false
	}
	if p.SelectedIndex < 0 || p.SelectedIndex >= MaxClassicServers {
		return false
	}
	if p.Country != "" && (len(p.Country) != 2 || p.Country[0] < 'A' || p.Country[0] > 'Z' || p.Country[1] < 'A' || p.Country[1] > 'Z') {
		return false
	}
	if p.Favorites == nil || len(p.Favorites) > MaxClassicServers {
		return false
	}
	seen := make(map[int]bool, len(p.Favorites))
	for _, idx := range p.Favorites {
		if idx < 0 || idx >= MaxClassicServers || seen[idx] {
			return false
		}
		seen[idx] = true
	}
	return true
}

func validPinnedProtocol(proto string) bool {
	if proto == "" {
		return true
	}
	switch engine.ProtocolKind(proto) {
	case engine.ProtocolVLESSRealityTCP,
		engine.ProtocolVLESSRealityXHTTP,
		engine.ProtocolShadowTLSv3,
		engine.ProtocolHysteria2,
		engine.ProtocolVLESS,
		engine.ProtocolVMess,
		engine.ProtocolTrojan,
		engine.ProtocolShadowsocks,
		engine.ProtocolWireGuard,
		engine.ProtocolAnyTLS:
		return true
	default:
		return false
	}
}

func parseV1FrozenRequest(op string, params json.RawMessage) (handled bool, err error) {
	switch op {
	case "pause":
		var p struct {
			Minutes *int `json:"minutes"`
		}
		if envelope.ExactMembers(params, "minutes") != nil || envelope.DecodeStrict(params, &p) != nil || p.Minutes == nil {
			return true, ErrRequest
		}
		if *p.Minutes != 5 && *p.Minutes != 15 && *p.Minutes != 60 {
			return true, ErrRequest
		}
		return true, nil

	case "resume", "select_netode_profile", "probe_active_rtt", "expert_settings_status", "telemetry_status", "submit_reachability_summary",
		"session_transactions", "transactions_status", "session_referral", "referral_status":
		if envelope.ExactMembers(params) != nil {
			return true, ErrRequest
		}
		return true, nil

	case "classic_select_active", "classic_link_take":
		var p struct {
			ID string `json:"profile_id"`
		}
		if envelope.ExactMembers(params, "profile_id") != nil || envelope.DecodeStrict(params, &p) != nil || !profile.ValidID(p.ID) {
			return true, ErrRequest
		}
		return true, nil

	case "classic_preferences":
		var p ClassicPreferences
		if envelope.ExactMembers(params, "profile_id", "mode", "selected_index", "country", "favorites", "favorites_only") != nil ||
			envelope.DecodeStrict(params, &p) != nil || !validClassicPreferences(p) {
			return true, ErrRequest
		}
		return true, nil

	case "classic_batch_check":
		var p struct {
			ProfileID string `json:"profile_id"`
			Revision  string `json:"revision"`
			Indices   []int  `json:"indices"`
		}
		if envelope.ExactMembers(params, "profile_id", "revision", "indices") != nil ||
			envelope.DecodeStrict(params, &p) != nil ||
			!profile.ValidID(p.ProfileID) || !profile.ValidID(p.Revision) ||
			len(p.Indices) < 1 || len(p.Indices) > 10 {
			return true, ErrRequest
		}
		seen := make(map[int]bool, len(p.Indices))
		for _, idx := range p.Indices {
			if idx < 0 || idx >= MaxClassicServers || seen[idx] {
				return true, ErrRequest
			}
			seen[idx] = true
		}
		return true, nil

	case "classic_batch_status", "cancel_classic_batch_check":
		var p struct {
			JobID string `json:"job_id"`
		}
		if envelope.ExactMembers(params, "job_id") != nil || envelope.DecodeStrict(params, &p) != nil || !profile.ValidID(p.JobID) {
			return true, ErrRequest
		}
		return true, nil

	case "set_expert_settings":
		var p struct {
			ExpertMode      *bool `json:"expert_mode"`
			PreferTCPMobile *bool `json:"prefer_tcp_mobile"`
		}
		if envelope.ExactMembers(params, "expert_mode", "prefer_tcp_mobile") != nil ||
			envelope.DecodeStrict(params, &p) != nil || p.ExpertMode == nil || p.PreferTCPMobile == nil {
			return true, ErrRequest
		}
		return true, nil

	case "set_protocol_pin":
		var p struct {
			HostID   string `json:"host_id"`
			Protocol string `json:"protocol"`
		}
		if envelope.ExactMembers(params, "host_id", "protocol") != nil || envelope.DecodeStrict(params, &p) != nil {
			return true, ErrRequest
		}
		if p.HostID != "" && !profile.ValidID(p.HostID) {
			return true, ErrRequest
		}
		if !validPinnedProtocol(p.Protocol) {
			return true, ErrRequest
		}
		return true, nil

	case "apply_emergency_code":
		var p struct {
			Code string `json:"code"`
		}
		if envelope.ExactMembers(params, "code") != nil || envelope.DecodeStrict(params, &p) != nil ||
			len(strings.TrimSpace(p.Code)) < 1 || len(p.Code) > trust.MaxEmergencyCodeLen {
			return true, ErrRequest
		}
		return true, nil

	case "set_telemetry_opt_in":
		var p struct {
			OptIn    *bool `json:"opt_in"`
			Prompted *bool `json:"prompted"`
		}
		if envelope.ExactMembers(params, "opt_in", "prompted") != nil ||
			envelope.DecodeStrict(params, &p) != nil || p.OptIn == nil || p.Prompted == nil {
			return true, ErrRequest
		}
		return true, nil

	case "session_balance_pay":
		var p struct {
			PlanID          string `json:"plan_id"`
			SubscriptionID  string `json:"subscription_id"`
			CatalogRevision string `json:"catalog_revision"`
			IdempotencyKey  string `json:"idempotency_key"`
		}
		if envelope.ExactMembers(params, "plan_id", "subscription_id", "catalog_revision", "idempotency_key") != nil ||
			envelope.DecodeStrict(params, &p) != nil || !profile.ValidID(p.PlanID) ||
			len(p.CatalogRevision) < 1 || len(p.CatalogRevision) > 128 || !uuidV4Pattern.MatchString(p.IdempotencyKey) {
			return true, ErrRequest
		}
		if p.SubscriptionID != "" {
			if _, ok := profile.SubscriptionVariant(p.SubscriptionID); !ok {
				return true, ErrRequest
			}
		}
		return true, nil

	case "session_balance_topup_link":
		var p struct {
			AmountMinor    *int   `json:"amount_minor"`
			Currency       string `json:"currency"`
			PaymentMethod  string `json:"payment_method"`
			IdempotencyKey string `json:"idempotency_key"`
		}
		if envelope.ExactMembers(params, "amount_minor", "currency", "payment_method", "idempotency_key") != nil ||
			envelope.DecodeStrict(params, &p) != nil || p.AmountMinor == nil || *p.AmountMinor <= 0 || *p.AmountMinor > 100000000 ||
			(p.Currency != "EUR" && p.Currency != "RUB") ||
			(p.PaymentMethod != "sbp" && p.PaymentMethod != "card_rub" && p.PaymentMethod != "crypto") ||
			!uuidV4Pattern.MatchString(p.IdempotencyKey) {
			return true, ErrRequest
		}
		return true, nil

	case "session_billing_upgrade":
		var p struct {
			SubscriptionID string `json:"subscription_id"`
			PlanID         string `json:"plan_id"`
			IdempotencyKey string `json:"idempotency_key"`
		}
		if envelope.ExactMembers(params, "subscription_id", "plan_id", "idempotency_key") != nil ||
			envelope.DecodeStrict(params, &p) != nil || !profile.ValidID(p.PlanID) || !uuidV4Pattern.MatchString(p.IdempotencyKey) {
			return true, ErrRequest
		}
		if _, ok := profile.SubscriptionVariant(p.SubscriptionID); !ok {
			return true, ErrRequest
		}
		return true, nil

	case "session_account_settings":
		var p struct {
			PreferredCurrency string `json:"preferred_currency"`
		}
		if envelope.ExactMembers(params, "preferred_currency") != nil || envelope.DecodeStrict(params, &p) != nil ||
			(p.PreferredCurrency != "EUR" && p.PreferredCurrency != "RUB") {
			return true, ErrRequest
		}
		return true, nil

	case "session_reset_subscription_link":
		var p struct {
			SubscriptionID string `json:"subscription_id"`
			Confirm        *bool  `json:"confirm"`
			IdempotencyKey string `json:"idempotency_key"`
		}
		if envelope.ExactMembers(params, "subscription_id", "confirm", "idempotency_key") != nil ||
			envelope.DecodeStrict(params, &p) != nil || p.Confirm == nil || !*p.Confirm || !uuidV4Pattern.MatchString(p.IdempotencyKey) {
			return true, ErrRequest
		}
		if _, ok := profile.SubscriptionVariant(p.SubscriptionID); !ok {
			return true, ErrRequest
		}
		return true, nil

	case "session_consultant_chat":
		var p struct {
			SessionID string `json:"session_id"`
			Message   string `json:"message"`
			Lang      string `json:"lang"`
		}
		if envelope.ExactMembers(params, "session_id", "message", "lang") != nil ||
			envelope.DecodeStrict(params, &p) != nil ||
			(p.SessionID != "" && !profile.ValidID(p.SessionID)) ||
			len(strings.TrimSpace(p.Message)) < 1 || len(p.Message) > 4000 ||
			(p.Lang != "ru" && p.Lang != "en") {
			return true, ErrRequest
		}
		return true, nil
	}
	return false, nil
}

func applyV1FrozenRequest(s *State, roots map[uint64]trust.Root, current trust.Root, r Request, n int64) (handled bool, mutated bool, data any, err error) {
	switch r.Op {
	case "pause":
		var p struct {
			Minutes int `json:"minutes"`
		}
		_ = json.Unmarshal(r.Params, &p)
		until := n + int64(p.Minutes)*60
		s.Pause = &PauseState{PauseUntil: until}
		if s.Recovery != nil {
			s.Recovery.Desired = false
		}
		return true, true, map[string]any{
			"pause_until":      until,
			"lockdown_warning": false,
		}, nil

	case "resume":
		s.Pause = nil
		if s.Recovery != nil {
			s.Recovery.Desired = true
		}
		return true, true, map[string]any{
			"pause_until": int64(0),
			"resumed":     true,
		}, nil

	case "classic_select_active":
		var p struct {
			ID string `json:"profile_id"`
		}
		_ = json.Unmarshal(r.Params, &p)
		s.ClassicActiveProfileID = p.ID
		return true, true, map[string]any{"active_profile_id": p.ID}, nil

	case "select_netode_profile":
		s.ClassicActiveProfileID = ""
		return true, true, map[string]any{"active_profile_id": ""}, nil

	case "classic_preferences":
		var p ClassicPreferences
		_ = json.Unmarshal(r.Params, &p)
		updated := false
		for i, existing := range s.ClassicPrefs {
			if existing.ProfileID == p.ProfileID {
				s.ClassicPrefs[i] = p
				updated = true
				break
			}
		}
		if !updated {
			if len(s.ClassicPrefs) >= 32 {
				s.ClassicPrefs = s.ClassicPrefs[1:]
			}
			s.ClassicPrefs = append(s.ClassicPrefs, p)
		}
		return true, true, p, nil

	case "expert_settings_status":
		es := ExpertSettings{}
		if s.ExpertSettings != nil {
			es = *s.ExpertSettings
		}
		return true, false, es, nil

	case "set_expert_settings":
		var p struct {
			ExpertMode      bool `json:"expert_mode"`
			PreferTCPMobile bool `json:"prefer_tcp_mobile"`
		}
		_ = json.Unmarshal(r.Params, &p)
		if s.ExpertSettings == nil {
			s.ExpertSettings = &ExpertSettings{}
		}
		s.ExpertSettings.ExpertMode = p.ExpertMode
		s.ExpertSettings.PreferTCPMobile = p.PreferTCPMobile
		if !p.ExpertMode {
			s.ExpertSettings.PinnedHostID = ""
			s.ExpertSettings.PinnedProtocol = ""
		}
		return true, true, *s.ExpertSettings, nil

	case "set_protocol_pin":
		var p struct {
			HostID   string `json:"host_id"`
			Protocol string `json:"protocol"`
		}
		_ = json.Unmarshal(r.Params, &p)
		if s.ExpertSettings == nil {
			s.ExpertSettings = &ExpertSettings{}
		}
		if p.Protocol == "" {
			s.ExpertSettings.PinnedHostID = ""
			s.ExpertSettings.PinnedProtocol = ""
		} else {
			s.ExpertSettings.PinnedHostID = p.HostID
			s.ExpertSettings.PinnedProtocol = p.Protocol
		}
		return true, true, *s.ExpertSettings, nil

	case "apply_emergency_code":
		var p struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(r.Params, &p)
		var del *trust.Delegation
		if s.Delegation != nil {
			if d, _, delErr := trustAt(*s.Delegation, roots, n); delErr == nil && d.RootVersion == current.Version {
				del = &d
			}
		}
		payload, verifyErr := trust.VerifyEmergencyCode(p.Code, current, del, time.Unix(n, 0))
		if verifyErr != nil {
			return true, false, nil, verifyErr
		}
		// Never weaken HWM checkpoints: enforce monotonic epoch/seq for emergency codes too.
		if s.Emergency != nil {
			if payload.Epoch < s.Emergency.Epoch || (payload.Epoch == s.Emergency.Epoch && payload.Sequence < s.Emergency.Sequence) {
				return true, false, nil, envelope.ErrRollback
			}
		}
		s.Emergency = &EmergencyState{
			Epoch:     payload.Epoch,
			Sequence:  payload.Sequence,
			ExpiresAt: payload.ExpiresAt,
			AppliedAt: n,
			Edges:     payload.Edges,
		}
		return true, true, map[string]any{
			"applied":     true,
			"edges_added": len(payload.Edges),
			"expires_at":  payload.ExpiresAt,
		}, nil

	case "telemetry_status":
		ts := TelemetryState{}
		if s.Telemetry != nil {
			ts = *s.Telemetry
		}
		return true, false, ts, nil

	case "set_telemetry_opt_in":
		var p struct {
			OptIn    bool `json:"opt_in"`
			Prompted bool `json:"prompted"`
		}
		_ = json.Unmarshal(r.Params, &p)
		if s.Telemetry == nil {
			s.Telemetry = &TelemetryState{}
		}
		s.Telemetry.OptIn = p.OptIn
		s.Telemetry.Prompted = p.Prompted
		return true, true, *s.Telemetry, nil

	case "submit_reachability_summary":
		if s.Telemetry == nil || !s.Telemetry.OptIn {
			return true, false, nil, ErrTelemetryDisabled
		}
		s.Telemetry.LastSubmittedAt = n
		return true, true, map[string]any{
			"submitted":         true,
			"last_submitted_at": n,
		}, nil
	}
	return false, false, nil, nil
}
