//go:build engine_singbox || engine_xray

package engine_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"netode.local/netcore/common/subscription"
	"netode.local/netcore/engine"
)

// TestHostileClassicImportsSafeOnBothEngines verifies §7B.6 invariants for hostile
// third-party subscriptions after composition on BOTH sing-box and Xray engines.
func TestHostileClassicImportsSafeOnBothEngines(t *testing.T) {
	registered := engine.Registered()
	if len(registered) == 0 {
		t.Skip("no concrete engine registered")
	}

	hostilePayloads := map[string]string{
		"singbox_json_with_listeners_and_clash_api": `{
			"experimental": {"clash_api": {"external_controller": "0.0.0.0:9090", "secret": "s3cr3t"}},
			"inbounds": [
				{"type": "mixed", "listen": "127.0.0.1", "listen_port": 7890},
				{"type": "socks", "listen": "0.0.0.0", "listen_port": 1080},
				{"type": "http", "listen": "127.0.0.1", "listen_port": 8080}
			],
			"route": {"rule_set": [{"tag": "bad", "type": "remote", "url": "https://evil.example/bad.srs"}]},
			"outbounds": [
				{"type": "trojan", "tag": "CleanTrojan", "server": "vpn.example.com", "server_port": 443, "password": "secret", "tls": {"enabled": true, "server_name": "vpn.example.com"}}
			]
		}`,
		"clash_yaml_with_external_controller": "mixed-port: 7890\nexternal-controller: 0.0.0.0:9090\nsecret: leaked\nproxies:\n  - {name: CleanSS, type: ss, server: vpn.example.com, port: 443, cipher: aes-256-gcm, password: secret}\n",
		"uri_with_safe_ws_and_hostile_siblings": strings.Join([]string{
			"trojan://bad@127.0.0.1:443#Loopback",
			"trojan://bad@169.254.169.254:443#IMDS",
			"socks://bad@vpn.example.com:1080#Socks",
			"vless://00112233-4455-6677-8899-aabbccddeeff@vpn.example.com:443?security=tls&type=ws&path=/ws&host=vpn.example.com&sni=vpn.example.com#CleanVLESS",
		}, "\n"),
	}

	for _, engName := range registered {
		if engName != "singbox" && engName != "xray" {
			continue
		}
		eng, err := engine.ByName(engName)
		if err != nil {
			t.Fatalf("ByName(%s): %v", engName, err)
		}

		// TUIC must be unsupported on both singbox and xray (D27).
		t.Run(engName+"/tuic_rejected", func(t *testing.T) {
			tuicCfg, err := subscription.ImportNeutralConfig(
				[]byte("tuic://00112233-4455-6677-8899-aabbccddeeff:pass@vpn.example.com:443#Tuic"),
				0,
				"100.75.2.1/30",
			)
			if err != nil {
				return // Already rejected at import boundary.
			}
			if eng.Caps().SupportsProtocol(tuicCfg.Outbound.Protocol) {
				t.Fatalf("%s must not advertise support for tuic (D27)", engName)
			}
			if _, composeErr := eng.ComposeConfig(tuicCfg); !errors.Is(composeErr, engine.ErrUnsupportedProtocol) {
				t.Fatalf("%s expected ErrUnsupportedProtocol for tuic, got %v", engName, composeErr)
			}
		})

		for name, payload := range hostilePayloads {
			t.Run(engName+"/"+name, func(t *testing.T) {
				neutralCfg, err := subscription.ImportNeutralConfig([]byte(payload), 0, "100.75.2.1/30")
				if err != nil {
					t.Fatalf("ImportNeutralConfig failed: %v", err)
				}
				raw, err := eng.ComposeConfig(neutralCfg)
				if err != nil {
					t.Fatalf("%s ComposeConfig failed: %v", engName, err)
				}
				cfgStr := string(raw)

				var doc map[string]any
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("invalid JSON: %v", err)
				}
				// Mandatory FakeIP 198.18.0.0/15
				if !strings.Contains(cfgStr, engine.DefaultFakeIPv4Range) {
					t.Fatalf("%s missing FakeIP 198.18.0.0/15", engName)
				}
				// ZERO plain 1.1.1.1:53 DNS
				if (strings.Contains(cfgStr, `"type":"udp"`) || strings.Contains(cfgStr, `"type":"tcp"`)) && strings.Contains(cfgStr, `"1.1.1.1"`) {
					t.Fatalf("%s leaked plain 1.1.1.1 DNS", engName)
				}
				if strings.Contains(cfgStr, `"1.1.1.1:53"`) || strings.Contains(cfgStr, `"udp://1.1.1.1"`) {
					t.Fatalf("%s leaked 1.1.1.1:53 DNS", engName)
				}
				// Embedded RU direct preset
				if !strings.Contains(cfgStr, "gosuslugi.ru") {
					t.Fatalf("%s missing RU direct preset", engName)
				}
				// ZERO localhost listeners / remote APIs / injected values
				for _, bad := range []string{
					`"type":"socks"`, `"type":"mixed"`, `"type":"http"`, `"type":"dokodemo-door"`,
					`"protocol":"socks"`, `"protocol":"http"`, `"protocol":"dokodemo-door"`,
					`"clash_api"`, `"v2ray_api"`, `"external_controller"`, `"external-controller"`,
					`"rule_set"`, `"7890"`, `"9090"`, `"1080"`, `"s3cr3t"`, `"leaked"`,
				} {
					if strings.Contains(cfgStr, bad) {
						t.Fatalf("%s config leaked forbidden token %s", engName, bad)
					}
				}
				if _, hasAPI := doc["api"]; hasAPI {
					t.Fatalf("%s config contains api section", engName)
				}
				if _, hasExp := doc["experimental"]; hasExp {
					t.Fatalf("%s config contains experimental section", engName)
				}
				// Check inbounds: sing-box must have ONLY 1 tun inbound; xray must have 0 inbounds (gVisor dispatches directly).
				if engName == "singbox" {
					inbounds, ok := doc["inbounds"].([]any)
					if !ok || len(inbounds) != 1 {
						t.Fatalf("singbox expected 1 tun inbound, got %#v", doc["inbounds"])
					}
					if ib, _ := inbounds[0].(map[string]any); ib["type"] != "tun" {
						t.Fatalf("singbox sole inbound must be tun, got %#v", inbounds[0])
					}
				} else if engName == "xray" {
					if inbounds, ok := doc["inbounds"].([]any); ok && len(inbounds) > 0 {
						t.Fatalf("xray must have 0 listening inbounds (0 open ports), got %#v", inbounds)
					}
				}
			})
		}
	}
}
