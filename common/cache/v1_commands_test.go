package cache

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
)

func testRootAndKeys(now time.Time) (trust.Root, []ed25519.PrivateKey) {
	k1 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{61}, 32))
	k2 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{62}, 32))
	enc := base64.RawURLEncoding.EncodeToString
	root := trust.Root{
		V:         1,
		Type:      "root",
		Version:   1,
		ExpiresAt: now.Unix() + 86400*365,
		Threshold: 2,
		Keys: []trust.Key{
			{ID: "root-1", PublicKey: enc(k1.Public().(ed25519.PublicKey))},
			{ID: "root-2", PublicKey: enc(k2.Public().(ed25519.PublicKey))},
		},
	}
	return root, []ed25519.PrivateKey{k1, k2}
}

func makeReq(t *testing.T, id, op string, params any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"v": 2, "id": id, "op": op, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestV1FrozenCoreApiCommands(t *testing.T) {
	now := time.Unix(1800000000, 0)
	root, keys := testRootAndKeys(now)
	scope := envelope.Scope{
		AccountScope:        "acct-1",
		DeviceKeyThumbprint: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32)),
		ProfileVariant:      "singbox-v1",
	}
	sample := Sample{Wall: now.Unix(), Elapsed: 1000, Boot: 1}
	var state []byte

	// 1. Classic index limit raised to 256 (255 valid, 256 rejected).
	if _, err := ParseRequest(makeReq(t, "c1", "classic_connect", map[string]any{"revision": "rev1", "index": 255})); err != nil {
		t.Fatalf("expected index 255 valid, got %v", err)
	}
	if _, err := ParseRequest(makeReq(t, "c2", "classic_connect", map[string]any{"revision": "rev1", "index": 256})); err == nil {
		t.Fatal("expected index 256 rejected")
	}

	// 2. Pause & Resume.
	res, err := Apply(state, makeReq(t, "p1", "pause", map[string]any{"minutes": 15}), root, scope, sample)
	if err != nil {
		t.Fatalf("pause failed: %v", err)
	}
	state = res.State
	if res.Response.Data.(map[string]any)["pause_until"].(int64) != now.Unix()+900 {
		t.Fatalf("unexpected pause_until: %+v", res.Response.Data)
	}
	if _, err := ParseRequest(makeReq(t, "pbad", "pause", map[string]any{"minutes": 10})); err == nil {
		t.Fatal("expected invalid pause minutes=10 rejected")
	}
	res, err = Apply(state, makeReq(t, "r1", "resume", map[string]any{}), root, scope, sample)
	if err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	state = res.State

	// 3. Classic select active & preferences & batch check parsing.
	res, err = Apply(state, makeReq(t, "ca1", "classic_select_active", map[string]any{"profile_id": "classic-1"}), root, scope, sample)
	if err != nil {
		t.Fatalf("classic_select_active failed: %v", err)
	}
	state = res.State
	res, err = Apply(state, makeReq(t, "cp1", "classic_preferences", map[string]any{
		"profile_id": "classic-1", "mode": "fixed", "selected_index": 200, "country": "NL", "favorites": []int{0, 5, 200}, "favorites_only": true,
	}), root, scope, sample)
	if err != nil {
		t.Fatalf("classic_preferences failed: %v", err)
	}
	state = res.State
	if _, err := ParseRequest(makeReq(t, "cb1", "classic_batch_check", map[string]any{
		"profile_id": "classic-1", "revision": "rev-1", "indices": []int{0, 1, 2, 255},
	})); err != nil {
		t.Fatalf("classic_batch_check parse failed: %v", err)
	}
	if _, err := ParseRequest(makeReq(t, "cb2", "classic_batch_check", map[string]any{
		"profile_id": "classic-1", "revision": "rev-1", "indices": []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
	})); err == nil {
		t.Fatal("expected >10 batch check indices rejected")
	}
	for _, op := range []string{"classic_batch_status", "cancel_classic_batch_check"} {
		if _, err := ParseRequest(makeReq(t, "cbj", op, map[string]any{"job_id": "job-1"})); err != nil {
			t.Fatalf("%s parse failed: %v", op, err)
		}
	}
	if _, err := ParseRequest(makeReq(t, "clt", "classic_link_take", map[string]any{"profile_id": "classic-1"})); err != nil {
		t.Fatalf("classic_link_take parse failed: %v", err)
	}

	// 4. Expert mode & protocol pin.
	res, err = Apply(state, makeReq(t, "ex1", "set_expert_settings", map[string]any{"expert_mode": true, "prefer_tcp_mobile": true}), root, scope, sample)
	if err != nil {
		t.Fatalf("set_expert_settings failed: %v", err)
	}
	state = res.State
	res, err = Apply(state, makeReq(t, "ex2", "set_protocol_pin", map[string]any{"host_id": "node-4", "protocol": "vless-reality-xhttp"}), root, scope, sample)
	if err != nil {
		t.Fatalf("set_protocol_pin failed: %v", err)
	}
	state = res.State
	res, err = Apply(state, makeReq(t, "ex3", "expert_settings_status", map[string]any{}), root, scope, sample)
	if err != nil {
		t.Fatalf("expert_settings_status failed: %v", err)
	}
	es := res.Response.Data.(ExpertSettings)
	if !es.ExpertMode || !es.PreferTCPMobile || es.PinnedHostID != "node-4" || es.PinnedProtocol != "vless-reality-xhttp" {
		t.Fatalf("unexpected expert settings: %+v", es)
	}

	// 5. Tier 4 apply_emergency_code.
	enc := base64.RawURLEncoding.EncodeToString
	code, err := trust.EncodeEmergencyCode(trust.EmergencyPayload{
		V: 1, KeyID: "root-1", Epoch: 1, Sequence: 2,
		IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 3600,
		Edges: []trust.EmergencyEdge{{
			ID: "rescue-1", ServerName: "rescue.netode.xyz",
			Addresses: []string{"192.0.2.99"}, Pins: []string{enc(bytes.Repeat([]byte{8}, 32))},
		}},
	}, []string{"root-1", "root-2"}, keys)
	if err != nil {
		t.Fatal(err)
	}
	res, err = Apply(state, makeReq(t, "em1", "apply_emergency_code", map[string]any{"code": code}), root, scope, sample)
	if err != nil {
		t.Fatalf("apply_emergency_code failed: %v", err)
	}
	state = res.State
	if res.Response.Data.(map[string]any)["edges_added"].(int) != 1 {
		t.Fatalf("unexpected emergency response: %+v", res.Response.Data)
	}
	// Reject invalid code with exact error code.
	if _, err := Apply(state, makeReq(t, "em2", "apply_emergency_code", map[string]any{"code": "BAD"}), root, scope, sample); Code(err) != "EMERGENCY_CODE_INVALID" {
		t.Fatalf("expected EMERGENCY_CODE_INVALID, got %s (%v)", Code(err), err)
	}

	// 6. Voluntary telemetry.
	if _, err := Apply(state, makeReq(t, "tel0", "submit_reachability_summary", map[string]any{}), root, scope, sample); Code(err) != "TELEMETRY_DISABLED" {
		t.Fatalf("expected TELEMETRY_DISABLED before opt-in, got %s", Code(err))
	}
	res, err = Apply(state, makeReq(t, "tel1", "set_telemetry_opt_in", map[string]any{"opt_in": true, "prompted": true}), root, scope, sample)
	if err != nil {
		t.Fatalf("set_telemetry_opt_in failed: %v", err)
	}
	state = res.State
	res, err = Apply(state, makeReq(t, "tel2", "submit_reachability_summary", map[string]any{}), root, scope, sample)
	if err != nil {
		t.Fatalf("submit_reachability_summary failed: %v", err)
	}
	state = res.State
	res, err = Apply(state, makeReq(t, "tel3", "telemetry_status", map[string]any{}), root, scope, sample)
	if err != nil {
		t.Fatalf("telemetry_status failed: %v", err)
	}
	ts := res.Response.Data.(TelemetryState)
	if !ts.OptIn || !ts.Prompted || ts.LastSubmittedAt != now.Unix() {
		t.Fatalf("unexpected telemetry status: %+v", ts)
	}

	// 7. Validate frozen Mobile API v1 session commands in ParseRequest.
	const uuid4 = "11111111-2222-4333-8444-555555555555"
	sessionReqs := [][]byte{
		makeReq(t, "s1", "session_transactions", map[string]any{}),
		makeReq(t, "s2", "transactions_status", map[string]any{}),
		makeReq(t, "s3", "session_balance_pay", map[string]any{"plan_id": "vpn_1m", "subscription_id": "17", "catalog_revision": "rev1", "idempotency_key": uuid4}),
		makeReq(t, "s4", "session_balance_topup_link", map[string]any{"amount_minor": 50000, "currency": "RUB", "payment_method": "sbp", "idempotency_key": uuid4}),
		makeReq(t, "s5", "session_billing_upgrade", map[string]any{"subscription_id": "17", "plan_id": "vpn_1y", "idempotency_key": uuid4}),
		makeReq(t, "s6", "session_referral", map[string]any{}),
		makeReq(t, "s7", "referral_status", map[string]any{}),
		makeReq(t, "s8", "session_account_settings", map[string]any{"preferred_currency": "EUR"}),
		makeReq(t, "s9", "session_reset_subscription_link", map[string]any{"subscription_id": "17", "confirm": true, "idempotency_key": uuid4}),
		makeReq(t, "s10", "session_consultant_chat", map[string]any{"session_id": "chat-1", "message": "Hello", "lang": "en"}),
	}
	for i, raw := range sessionReqs {
		if _, err := ParseRequest(raw); err != nil {
			t.Fatalf("session req %d failed ParseRequest: %v", i, err)
		}
	}

	// 8. Validate server_check manual probe flag (v1.0.10 regression guard).
	for _, valid := range [][]byte{
		makeReq(t, "sc1", "server_check", map[string]any{"connect": false}),
		makeReq(t, "sc2", "server_check", map[string]any{"connect": false, "manual": true}),
		makeReq(t, "sc3", "server_check", map[string]any{"connect": false, "manual": false}),
		makeReq(t, "sc4", "server_check", map[string]any{"connect": true, "temporary_auto": true}),
	} {
		if _, err := ParseRequest(valid); err != nil {
			t.Fatalf("valid server_check rejected: %s (%v)", string(valid), err)
		}
	}
	for _, invalid := range [][]byte{
		makeReq(t, "sc5", "server_check", map[string]any{"connect": true, "manual": true}),
		makeReq(t, "sc6", "server_check", map[string]any{"connect": false, "manual": nil}),
		makeReq(t, "sc7", "server_check", map[string]any{"connect": false, "manual": true, "temporary_auto": false}),
	} {
		if _, err := ParseRequest(invalid); err == nil {
			t.Fatalf("invalid server_check accepted: %s", string(invalid))
		}
	}

	// 9. Validate select_netode_profile & probe_active_rtt (v1.0.15).
	res, err = Apply(state, makeReq(t, "snp1", "select_netode_profile", map[string]any{}), root, scope, sample)
	if err != nil {
		t.Fatalf("select_netode_profile failed: %v", err)
	}
	state = res.State
	if res.Response.Data.(map[string]any)["active_profile_id"].(string) != "" {
		t.Fatalf("expected cleared active_profile_id, got %+v", res.Response.Data)
	}
	if _, err := ParseRequest(makeReq(t, "snp-bad", "select_netode_profile", map[string]any{"extra": 1})); err == nil {
		t.Fatal("expected select_netode_profile with params rejected")
	}
	if _, err := ParseRequest(makeReq(t, "rtt1", "probe_active_rtt", map[string]any{})); err != nil {
		t.Fatalf("probe_active_rtt parse failed: %v", err)
	}
	if _, err := ParseRequest(makeReq(t, "rtt-bad", "probe_active_rtt", map[string]any{"host": "x"})); err == nil {
		t.Fatal("expected probe_active_rtt with params rejected")
	}

	// 10. Validate all 6 Support v2 IPC commands (v1.0.15).
	const att1 = "0123456789abcdef0123456789abcdef"
	const att2 = "fedcba9876543210fedcba9876543210"
	const att3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const att4 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	validSupportV2 := [][]byte{
		makeReq(t, "sv1", "session_support_v2_list", map[string]any{}),
		makeReq(t, "sv2", "session_support_v2_thread", map[string]any{"ticket_id": "42"}),
		makeReq(t, "sv3", "session_support_v2_create", map[string]any{
			"subject": "Connection issue", "message": "Details here", "attachment_ids": []string{}, "idempotency_key": uuid4,
		}),
		makeReq(t, "sv4", "session_support_v2_create", map[string]any{
			"subject": "Screenshot only", "message": "", "attachment_ids": []string{att1, att2}, "idempotency_key": uuid4,
		}),
		makeReq(t, "sv5", "session_support_v2_reply", map[string]any{
			"ticket_id": "42", "message": "Follow-up", "attachment_ids": []string{att1}, "idempotency_key": uuid4,
		}),
		makeReq(t, "sv6", "session_support_v2_reply", map[string]any{
			"ticket_id": "42", "message": "", "attachment_ids": []string{att1}, "idempotency_key": uuid4,
		}),
		makeReq(t, "sv7", "session_support_v2_upload_attachment", map[string]any{
			"upload_name": "img_01-screen.jpg", "content_type": "image/jpeg",
		}),
		makeReq(t, "sv8", "session_support_v2_upload_attachment", map[string]any{
			"upload_name": "shot.webp", "content_type": "image/webp",
		}),
		makeReq(t, "sv9", "session_support_v2_download_attachment", map[string]any{
			"attachment_id": att1,
		}),
	}
	for i, raw := range validSupportV2 {
		if _, err := ParseRequest(raw); err != nil {
			t.Fatalf("valid support v2 req %d rejected: %s (%v)", i, string(raw), err)
		}
	}
	invalidSupportV2 := [][]byte{
		makeReq(t, "iv1", "session_support_v2_list", map[string]any{"x": 1}),
		makeReq(t, "iv2", "session_support_v2_thread", map[string]any{"ticket_id": "0"}),
		makeReq(t, "iv3", "session_support_v2_thread", map[string]any{"ticket_id": "abc"}),
		makeReq(t, "iv4", "session_support_v2_create", map[string]any{
			"subject": "", "message": "hi", "attachment_ids": []string{}, "idempotency_key": uuid4,
		}),
		makeReq(t, "iv5", "session_support_v2_create", map[string]any{
			"subject": "ok", "message": "   ", "attachment_ids": []string{}, "idempotency_key": uuid4,
		}),
		makeReq(t, "iv6", "session_support_v2_create", map[string]any{
			"subject": "ok", "message": "hi", "attachment_ids": nil, "idempotency_key": uuid4,
		}),
		makeReq(t, "iv7", "session_support_v2_create", map[string]any{
			"subject": "ok", "message": "hi", "attachment_ids": []string{att1, att1}, "idempotency_key": uuid4,
		}),
		makeReq(t, "iv8", "session_support_v2_create", map[string]any{
			"subject": "ok", "message": "hi", "attachment_ids": []string{att1, att2, att3, att4}, "idempotency_key": uuid4,
		}),
		makeReq(t, "iv9", "session_support_v2_reply", map[string]any{
			"ticket_id": "42", "message": "", "attachment_ids": []string{}, "idempotency_key": uuid4,
		}),
		makeReq(t, "iv10", "session_support_v2_upload_attachment", map[string]any{
			"upload_name": "../etc.jpg", "content_type": "image/jpeg",
		}),
		makeReq(t, "iv11", "session_support_v2_upload_attachment", map[string]any{
			"upload_name": "a.gif", "content_type": "image/gif",
		}),
		makeReq(t, "iv12", "session_support_v2_download_attachment", map[string]any{
			"attachment_id": "not-hex-32",
		}),
	}
	for i, raw := range invalidSupportV2 {
		if _, err := ParseRequest(raw); err == nil {
			t.Fatalf("invalid support v2 req %d accepted: %s", i, string(raw))
		}
	}
}
