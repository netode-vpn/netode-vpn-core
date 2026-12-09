package cache

import (
	"encoding/base64"
	"encoding/json"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/internal/labfixture"
	"testing"
)

func TestSelectedProfileReceiptIsAtomicScopedAndDoesNotArmRecovery(t *testing.T) {
	state, _, sample := install(t)
	scope := labfixture.Scope()
	scope.ProfileVariant = "singbox-sub-2-v1"
	receipt := SessionSelection{OperationTag: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Session: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), SubscriptionID: "2"}
	profile := labfixture.Profile(testTime, 1, labfixture.Bundle(testTime, labfixture.Endpoint()), scope)
	params := map[string]any{"envelope": json.RawMessage(profile), "selection": receipt}
	request := labfixture.Request("select", "install_selected_profile", params)
	for _, bad := range []envelope.Scope{labfixture.Scope(), {AccountScope: "foreign", DeviceKeyThumbprint: scope.DeviceKeyThumbprint, ProfileVariant: scope.ProfileVariant}} {
		if _, err := Apply(state, request, labfixture.Root(), bad, sample); err == nil {
			t.Fatal("foreign selection accepted")
		}
	}
	wrong := receipt
	wrong.SubscriptionID = "3"
	params["selection"] = wrong
	if _, err := Apply(state, labfixture.Request("wrong", "install_selected_profile", params), labfixture.Root(), scope, sample); err == nil {
		t.Fatal("target/profile mismatch accepted")
	}
	params["selection"] = receipt
	next, err := Apply(state, request, labfixture.Root(), scope, sample)
	if err != nil {
		t.Fatal(err)
	}
	var saved State
	if json.Unmarshal(next.State, &saved) != nil || saved.SessionSelection == nil || *saved.SessionSelection != receipt || len(saved.Checkpoints) != 2 {
		t.Fatal("profile, receipt and independent checkpoint were not saved together")
	}
	if saved.Recovery != nil && saved.Recovery.Desired {
		t.Fatal("switch silently armed VPN")
	}
	status, err := Apply(next.State, labfixture.Request("status", "session_selection_status", map[string]any{}), labfixture.Root(), scope, sample)
	if err != nil || status.Response.Data.(map[string]any)["selection"] == nil {
		t.Fatal("receipt unavailable after restore", err)
	}
	// A successful later refresh retains the receipt until its journal finishes.
	refresh, err := Apply(next.State, labfixture.Request("refresh", "install_profile", map[string]any{"envelope": json.RawMessage(labfixture.Profile(testTime, 2, labfixture.Bundle(testTime, labfixture.Endpoint()), scope))}), labfixture.Root(), scope, sample)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(refresh.State, &saved)
	if saved.SessionSelection == nil {
		t.Fatal("refresh erased receipt")
	}
	cleared, err := Apply(refresh.State, labfixture.Request("clear", "clear_profile", map[string]any{}), labfixture.Root(), scope, sample)
	if err != nil {
		t.Fatal(err)
	}
	saved = State{}
	_ = json.Unmarshal(cleared.State, &saved)
	if saved.SessionSelection != nil || len(saved.Checkpoints) != 2 {
		t.Fatal("clear retained receipt or erased rollback protection")
	}
}

func TestUpgradeRetainsCompatibleGuestServerPreferences(t *testing.T) {
	raw, _, sample := install(t)
	guest, account := labfixture.Scope(), labfixture.Scope()
	guest.ProfileVariant, account.ProfileVariant = "singbox-guest-17-v1", "singbox-sub-17-v1"
	bundle := labfixture.Bundle(testTime, labfixture.Endpoint())
	host := bundle.Endpoints[0].HostInfo().ID
	installFor := func(state []byte, scope envelope.Scope) []byte {
		t.Helper()
		wire := labfixture.Profile(testTime, 1, bundle, scope)
		result, err := Apply(state, labfixture.Request("guest-profile", "install_profile", map[string]any{"envelope": json.RawMessage(wire)}), labfixture.Root(), scope, sample)
		if err != nil {
			t.Fatal(err)
		}
		return result.State
	}
	raw = installFor(raw, guest)
	result, err := Apply(raw, labfixture.Request("favorite", "set_server_preferences", map[string]any{
		"mode": "fixed", "host_id": host, "country": "", "favorites": []string{host}, "favorites_only": true,
	}), labfixture.Root(), guest, sample)
	if err != nil {
		t.Fatal(err)
	}
	var saved State
	if err := json.Unmarshal(installFor(result.State, account), &saved); err != nil {
		t.Fatal(err)
	}
	prefs := selection(saved, account)
	if prefs.Mode != "fixed" || prefs.HostID != host || !prefs.FavoritesOnly || len(prefs.Favorites) != 1 {
		t.Fatal("guest preferences did not carry to the owner account")
	}
}
