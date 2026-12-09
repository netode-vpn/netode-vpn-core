package netapi

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/profile"
	"netode.local/netcore/engine"
	"netode.local/netcore/internal/labfixture"
)

func TestTunnelBindingsAndNeutralComposition(t *testing.T) {
	// 1. Idempotent stop + zeroed stats when stopped.
	if err := StopEngineTunnel(); err != nil {
		t.Fatalf("StopEngineTunnel idle failed: %v", err)
	}
	statsRaw, err := EngineTunnelStats()
	if err != nil {
		t.Fatalf("EngineTunnelStats failed: %v", err)
	}
	var stats engine.Stats
	if err := json.Unmarshal(statsRaw, &stats); err != nil {
		t.Fatal(err)
	}
	if stats.EngineName != EngineName() || stats.UplinkBps != 0 || stats.DownlinkBps != 0 {
		t.Fatalf("unexpected idle tunnel stats: %+v", stats)
	}

	// 2. ComposeClassicNeutralConfig with custom rules + CheckNeutralConfig.
	rawSub := []byte("vless://00112233-4455-6677-8899-aabbccddeeff@nl.example.com:443?security=tls&type=ws&path=/ws#🇳🇱%20NL")
	rules := []byte(`[{"kind":"domain","value":"example.org","action":"direct"},{"kind":"ip","value":"192.0.2.0/24","action":"vpn"}]`)
	neutralBytes, err := ComposeClassicNeutralConfig(rawSub, 0, 1360, true, false, rules, true)
	if err != nil {
		t.Fatalf("ComposeClassicNeutralConfig failed: %v", err)
	}
	if err := CheckNeutralConfig(neutralBytes); err != nil {
		t.Fatalf("CheckNeutralConfig failed: %v", err)
	}
	var cfg engine.NeutralConfig
	if err := json.Unmarshal(neutralBytes, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.MTU != 1360 || !cfg.AllowLAN || !cfg.Routing.RussianDirectEnabled || !cfg.DNS.FakeIPEnabled || len(cfg.Routing.CustomRules) != 2 {
		t.Fatalf("unexpected classic neutral config: %+v", cfg)
	}

	// 3. StartEngineTunnel rejects invalid FD cleanly.
	if err := StartEngineTunnel(-1, 1400, "100.70.1.1/30", neutralBytes, nil); !errors.Is(err, engine.ErrInvalidTunDevice) {
		t.Fatalf("expected ErrInvalidTunDevice for fd=-1, got %v", err)
	}

	// 4. ClassicBatchCooldownSeconds returns 0 on fresh network.
	if rem := ClassicBatchCooldownSeconds("net-sig-fresh"); rem != 0 {
		t.Fatalf("expected 0 cooldown seconds, got %d", rem)
	}

	// 5. ClassicSubscriptionSummary exposes server_count and skipped_count.
	summaryRaw, err := ClassicSubscriptionSummary(append(rawSub, []byte("\ntrojan://bad@vpn.example.com:443?allowInsecure=1")...))
	if err != nil {
		t.Fatalf("ClassicSubscriptionSummary failed: %v", err)
	}
	var summary map[string]any
	if err := json.Unmarshal(summaryRaw, &summary); err != nil {
		t.Fatal(err)
	}
	if int(summary["server_count"].(float64)) != 1 || int(summary["skipped_count"].(float64)) != 1 {
		t.Fatalf("missing server_count/skipped_count in summary: %+v", summary)
	}

	// 6. ComposeProfileNeutralConfig with signed ProfileBundle v3 (cascade automatically skips ShadowTLS on xray).
	now := time.Unix(1800000000, 0)
	sample := cache.Sample{Wall: now.Unix(), Elapsed: 1000, Boot: 1}
	stateRes, err := cache.Apply(nil, labfixture.Request("trust", "install_trust", map[string]any{
		"envelope": json.RawMessage(labfixture.Delegation(now, 1, nil)),
	}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatal(err)
	}
	host := &profile.Host{ID: "node-nl", Name: "NL", Country: "NL", City: "Amsterdam"}
	bundleV3 := profile.Bundle{
		V:                3,
		RefreshAfter:     now.Unix() + 600,
		OfflineUntil:     now.Unix() + 86400,
		EntitlementUntil: now.Unix() + 86400,
		CascadePolicy: &engine.CascadePolicy{
			DefaultOrder:          []engine.ProtocolKind{engine.ProtocolShadowTLSv3, engine.ProtocolVLESSRealityTCP},
			MobileOrder:           []engine.ProtocolKind{engine.ProtocolShadowTLSv3, engine.ProtocolVLESSRealityTCP},
			WiFiOrder:             []engine.ProtocolKind{engine.ProtocolShadowTLSv3, engine.ProtocolVLESSRealityTCP},
			FirstAttemptTimeoutMs: 5000,
			TotalBudgetMs:         20000,
			PreferTCPOnMobile:     true,
		},
		Endpoints: []profile.Endpoint{
			{
				ID: "ep-stls", Protocol: string(engine.ProtocolShadowTLSv3), Server: "192.0.2.10", Port: 8443, Priority: 10, Host: host,
				ShadowTLS: &profile.ShadowTLS{Version: 3, Password: "outer", ServerName: "www.microsoft.com", InnerProtocol: "trojan", InnerPassword: "inner"},
			},
			{
				ID: "ep-vless", Protocol: string(engine.ProtocolVLESSRealityTCP), Server: "192.0.2.10", Port: 443, Priority: 20, Host: host,
				VLESS: profile.VLESS{UUID: "00112233-4455-6677-8899-aabbccddeeff", Flow: "xtls-rprx-vision"},
				TLS:   profile.Reality{Mode: "reality", ServerName: "www.microsoft.com", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "abcd", Fingerprint: "chrome"},
			},
		},
	}
	stateRes, err = cache.Apply(stateRes.State, labfixture.Request("prof", "install_profile", map[string]any{
		"envelope": json.RawMessage(labfixture.Profile(now, 1, bundleV3, labfixture.Scope())),
	}), labfixture.Root(), labfixture.Scope(), sample)
	if err != nil {
		t.Fatalf("install_profile v3 failed: %v", err)
	}
	marshal := func(v any) []byte { b, _ := json.Marshal(v); return b }

	// Empty endpointID invokes cascade: singbox picks ep-stls (first in policy), xray skips shadowtls and picks ep-vless!
	profNeutral, err := ComposeProfileNeutralConfig(
		stateRes.State, marshal(labfixture.Root()), marshal(labfixture.Scope()), marshal(sample),
		"", 1400, false, false, nil, true,
	)
	if err != nil {
		t.Fatalf("ComposeProfileNeutralConfig failed: %v", err)
	}
	if err := CheckNeutralConfig(profNeutral); err != nil {
		t.Fatalf("CheckNeutralConfig(profile) failed: %v", err)
	}
	var pCfg engine.NeutralConfig
	_ = json.Unmarshal(profNeutral, &pCfg)
	if EngineName() == "xray" && pCfg.Outbound.Protocol != engine.ProtocolVLESSRealityTCP {
		t.Fatalf("xray cascade did not skip shadowtls: got %s", pCfg.Outbound.Protocol)
	}
	if EngineName() == "singbox" && pCfg.Outbound.Protocol != engine.ProtocolShadowTLSv3 {
		t.Fatalf("singbox cascade did not pick first policy protocol: got %s", pCfg.Outbound.Protocol)
	}
	if !strings.HasPrefix(pCfg.TunAddress, "100.") {
		t.Fatalf("expected randomized RFC 6598 TUN address, got %q", pCfg.TunAddress)
	}
}
