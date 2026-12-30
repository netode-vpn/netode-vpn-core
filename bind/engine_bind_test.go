package netapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"netode.local/netcore/common/routing"
	"netode.local/netcore/engine"
)

func TestEngineBindParityAcrossBuildTags(t *testing.T) {
	name := EngineName()
	if name != "singbox" && name != "xray" {
		t.Fatalf("unexpected active engine name %q", name)
	}
	if Version() == "" {
		t.Fatal("Version() returned empty string")
	}
	capsRaw, err := EngineCapabilities()
	if err != nil {
		t.Fatalf("EngineCapabilities failed: %v", err)
	}
	var caps engine.EngineCaps
	if err := json.Unmarshal(capsRaw, &caps); err != nil {
		t.Fatal(err)
	}
	if caps.Name != name || !caps.SupportsFakeIP || !caps.SupportsGVisor {
		t.Fatalf("invalid engine caps: %+v", caps)
	}
	if name == "xray" && caps.SupportsShadowTLS {
		t.Fatal("xray must not claim ShadowTLS support")
	}
	if name == "singbox" && !caps.SupportsShadowTLS {
		t.Fatal("singbox must claim ShadowTLS support")
	}

	// Compose a NeutralConfig through the active engine.
	realityPub := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	neutral := engine.NeutralConfig{
		ProfileKind: "account",
		ProfileID:   "bind-test",
		Outbound: engine.OutboundSpec{
			Tag: "proxy", Protocol: engine.ProtocolVLESSRealityTCP, Server: "192.0.2.10", Port: 443,
			VLESS: &engine.VLESSSpec{UUID: "00112233-4455-6677-8899-aabbccddeeff", Flow: "xtls-rprx-vision"},
			TLS: &engine.TLSSpec{
				Enabled: true, ServerName: "www.microsoft.com", Fingerprint: "chrome",
				Reality: &engine.RealitySpec{PublicKey: realityPub, ShortID: "abcd"},
			},
		},
		DNS:        routing.DefaultNeutralDNS(),
		Routing:    routing.DefaultRussianDirectRouting(),
		MTU:        1400,
		TunAddress: "100.70.1.1/30",
	}
	neutralRaw, _ := json.Marshal(neutral)
	composed, err := ComposeNeutralConfig(neutralRaw)
	if err != nil {
		t.Fatalf("ComposeNeutralConfig failed: %v", err)
	}
	if !strings.Contains(composed, engine.DefaultFakeIPv4Range) {
		t.Fatalf("composed config missing FakeIP: %s", composed)
	}
	if strings.Contains(composed, `"type":"socks"`) || strings.Contains(composed, `"type":"mixed"`) || strings.Contains(composed, `"clash_api"`) {
		t.Fatalf("composed config leaked local listener: %s", composed)
	}

	// Opt-in LAN proxy should validate cleanly across both engine flavors.
	neutral.LanProxy = &engine.LanProxySpec{Enabled: true, Port: 10808}
	neutralLanRaw, _ := json.Marshal(neutral)
	if err := CheckNeutralConfig(neutralLanRaw); err != nil {
		t.Fatalf("CheckNeutralConfig with opt-in LanProxy failed: %v", err)
	}
	composedLan, err := ComposeNeutralConfig(neutralLanRaw)
	if err != nil {
		t.Fatalf("ComposeNeutralConfig with opt-in LanProxy failed: %v", err)
	}
	if name == "singbox" && !strings.Contains(composedLan, `"tag":"lan-proxy-in"`) {
		t.Fatalf("singbox config missing lan-proxy-in: %s", composedLan)
	}
	if name == "xray" && (!strings.Contains(composedLan, `"tag":"lan-socks-in"`) || !strings.Contains(composedLan, `"tag":"lan-http-in"`)) {
		t.Fatalf("xray config missing lan-socks-in/lan-http-in: %s", composedLan)
	}

	// Verify ClassicSubscriptionSummary includes metadata & engine capability flags.
	rawSub := []byte("vless://00112233-4455-6677-8899-aabbccddeeff@nl.example.com:443?security=tls&type=ws&path=/ws#🇳🇱%20NL-1\n" +
		"shadowtls://outer:inner@jp.example.com:8443?version=3&sni=www.microsoft.com&inner_protocol=trojan#🇯🇵%20JP-STLS")
	summaryRaw, err := ClassicSubscriptionSummary(rawSub)
	if err != nil {
		t.Fatalf("ClassicSubscriptionSummary failed: %v", err)
	}
	var summary struct {
		Names   []string         `json:"names"`
		Servers []map[string]any `json:"servers"`
	}
	if err := json.Unmarshal(summaryRaw, &summary); err != nil {
		t.Fatal(err)
	}
	if len(summary.Servers) != 2 {
		t.Fatalf("expected 2 servers in summary, got %d", len(summary.Servers))
	}
	stlsSupported := summary.Servers[1]["supported"].(bool)
	if name == "xray" && stlsSupported {
		t.Fatal("xray summary marked shadowtls-v3 as supported")
	}
	if name == "singbox" && !stlsSupported {
		t.Fatal("singbox summary marked shadowtls-v3 as unsupported")
	}

	// Verify batch cooldown helper.
	if rem := CheckClassicBatchCooldown("net-fresh-test", time.Now()); rem != 0 {
		t.Fatalf("expected 0 cooldown on fresh network, got %d", rem)
	}
}
