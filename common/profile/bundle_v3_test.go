package profile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/engine"
)

func signTestBundle(t *testing.T, now time.Time, data any) envelope.Object {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	pub := priv.Public().(ed25519.PublicKey)
	scope := envelope.Scope{
		AccountScope:        "acct-v3",
		DeviceKeyThumbprint: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)),
		ProfileVariant:      "singbox-sub-42-v1",
	}
	payload := map[string]any{
		"v":          1,
		"type":       "profile",
		"kid":        "profile-k1",
		"alg":        "Ed25519",
		"epoch":      1,
		"seq":        1,
		"issued_at":  now.Unix() - 30,
		"expires_at": now.Unix() + 3600,
		"scope":      scope,
		"data":       data,
	}
	p, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	const payloadType = "application/vnd.netode.profile.v1+json"
	sig := ed25519.Sign(priv, envelope.PAE(payloadType, p))
	dsse, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(p),
		"signatures":  []map[string]string{{"keyid": "profile-k1", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := envelope.Authority{
		KeyID:       "profile-k1",
		Kind:        envelope.Profile,
		Epoch:       1,
		MaxSequence: 100,
		PublicKey:   pub,
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
	}
	obj, err := envelope.Verify(dsse, auth, scope, now)
	if err != nil {
		t.Fatalf("verify test envelope: %v", err)
	}
	return obj
}

func sampleBundleV3Map(now time.Time) map[string]any {
	host := map[string]any{"id": "node-4", "name": "Нидерланды, Амстердам", "country": "NL", "city": "Амстердам"}
	return map[string]any{
		"v":                 3,
		"refresh_after":     now.Unix() + 600,
		"offline_until":     now.Unix() + 86400,
		"entitlement_until": now.Unix() + 86400,
		"cascade_policy": map[string]any{
			"default_order":            []string{"vless-reality-tcp", "vless-reality-xhttp", "shadowtls-v3", "hysteria2-salamander"},
			"mobile_order":             []string{"vless-reality-tcp", "vless-reality-xhttp", "shadowtls-v3", "hysteria2-salamander"},
			"wifi_order":               []string{"hysteria2-salamander", "vless-reality-tcp", "vless-reality-xhttp", "shadowtls-v3"},
			"first_attempt_timeout_ms": 5000,
			"total_budget_ms":          20000,
			"prefer_tcp_on_mobile":     true,
		},
		"endpoints": []any{
			map[string]any{
				"id": "node-4-vless-tcp", "protocol": "vless-reality-tcp", "server": "192.0.2.10", "port": 443, "priority": 10,
				"host":  host,
				"vless": map[string]any{"uuid": "00112233-4455-6677-8899-aabbccddeeff", "flow": "xtls-rprx-vision"},
				"tls": map[string]any{
					"mode": "reality", "server_name": "www.microsoft.com",
					"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "abcd", "fingerprint": "chrome",
				},
			},
			map[string]any{
				"id": "node-4-vless-xhttp", "protocol": "vless-reality-xhttp", "server": "192.0.2.10", "port": 443, "priority": 20,
				"host":  host,
				"vless": map[string]any{"uuid": "00112233-4455-6677-8899-aabbccddeeff", "flow": ""},
				"tls": map[string]any{
					"mode": "reality", "server_name": "www.microsoft.com",
					"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "abcd", "fingerprint": "chrome",
				},
				"xhttp": map[string]any{"path": "/assets/app.js", "host": "", "mode": "stream-one"},
			},
			map[string]any{
				"id": "node-4-shadowtls", "protocol": "shadowtls-v3", "server": "192.0.2.10", "port": 8443, "priority": 30,
				"host": host,
				"shadowtls": map[string]any{
					"version": 3, "password": "stls-shared-password", "server_name": "www.microsoft.com",
					"inner_protocol": "trojan", "inner_password": "trojan-user-password", "inner_method": "",
				},
			},
			map[string]any{
				"id": "node-4-hy2", "protocol": "hysteria2-salamander", "server": "192.0.2.10", "port": 443, "priority": 40,
				"host": host,
				"hysteria2": map[string]any{
					"password": "hy2-user-password", "server_name": "nl4.example.com",
					"obfs_type": "salamander", "obfs_password": "salamander-obfs-key",
					"up_mbps": 50, "down_mbps": 200, "alpn": []string{"h3"},
				},
			},
		},
	}
}

func TestDecodeBundleV3AndNeutralConversion(t *testing.T) {
	now := time.Unix(1800000000, 0)
	obj := signTestBundle(t, now, sampleBundleV3Map(now))
	bundle, err := DecodeBundle(obj)
	if err != nil {
		t.Fatalf("DecodeBundle v3 failed: %v", err)
	}
	if bundle.V != 3 || len(bundle.Endpoints) != 4 || bundle.CascadePolicy == nil {
		t.Fatalf("unexpected decoded v3 bundle: %+v", bundle)
	}
	for _, ep := range bundle.Endpoints {
		spec, err := ep.ToOutboundSpec()
		if err != nil {
			t.Fatalf("endpoint %s ToOutboundSpec failed: %v", ep.ID, err)
		}
		if spec.Protocol != ep.CanonicalProtocol() {
			t.Fatalf("endpoint %s protocol mismatch: got %s want %s", ep.ID, spec.Protocol, ep.CanonicalProtocol())
		}
		cfg, err := ep.ToNeutralConfig("sub-42", "100.70.1.1/30", engine.RoutingConfig{RejectIPv6: true}, 1400, false, false)
		if err != nil {
			t.Fatalf("endpoint %s ToNeutralConfig failed: %v", ep.ID, err)
		}
		if !cfg.DNS.FakeIPEnabled || cfg.DNS.FakeIPv4Range != engine.DefaultFakeIPv4Range {
			t.Fatalf("endpoint %s missing mandatory FakeIP", ep.ID)
		}
	}
}

func TestDecodeBundleV3RejectsInvalidFields(t *testing.T) {
	now := time.Unix(1800000000, 0)
	// Reject FakeIP range server IP.
	badIP := sampleBundleV3Map(now)
	badIP["endpoints"].([]any)[0].(map[string]any)["server"] = "198.18.0.1"
	if _, err := DecodeBundle(signTestBundle(t, now, badIP)); err == nil {
		t.Fatal("accepted FakeIP server address")
	}

	// Reject non-empty flow on XHTTP.
	badFlow := sampleBundleV3Map(now)
	badFlow["endpoints"].([]any)[1].(map[string]any)["vless"].(map[string]any)["flow"] = "xtls-rprx-vision"
	if _, err := DecodeBundle(signTestBundle(t, now, badFlow)); err == nil {
		t.Fatal("accepted vision flow on xhttp endpoint")
	}

	// Reject ShadowTLS version != 3.
	badSTLS := sampleBundleV3Map(now)
	badSTLS["endpoints"].([]any)[2].(map[string]any)["shadowtls"].(map[string]any)["version"] = 2
	if _, err := DecodeBundle(signTestBundle(t, now, badSTLS)); err == nil {
		t.Fatal("accepted shadowtls version 2")
	}

	// Reject mismatched host metadata for same host.id.
	badHost := sampleBundleV3Map(now)
	badHost["endpoints"].([]any)[3].(map[string]any)["host"] = map[string]any{"id": "node-4", "name": "Other", "country": "DE", "city": "Berlin"}
	if _, err := DecodeBundle(signTestBundle(t, now, badHost)); err == nil {
		t.Fatal("accepted mismatched host metadata")
	}
}

func TestInvisibleProtocolCascadeAndPinning(t *testing.T) {
	now := time.Unix(1800000000, 0)
	bundle, err := DecodeBundle(signTestBundle(t, now, sampleBundleV3Map(now)))
	if err != nil {
		t.Fatal(err)
	}

	xrayCaps := engine.EngineCaps{
		Name:              "xray",
		Protocols:         []engine.ProtocolKind{engine.ProtocolVLESSRealityTCP, engine.ProtocolVLESSRealityXHTTP, engine.ProtocolHysteria2},
		SupportsShadowTLS: false,
	}
	mem := NewCascadeMemory()

	// On Xray + WiFi, ShadowTLS is skipped automatically; WiFi order starts with Hysteria2.
	var stages []engine.ConnectStage
	res, err := RunCascade(context.Background(), CascadeOptions{
		Bundle:           bundle,
		HostID:           "node-4",
		NetworkKind:      NetworkWiFi,
		NetworkSignature: "wifi-home",
		EngineCaps:       xrayCaps,
		Memory:           mem,
		OnStage:          func(s engine.ConnectStage) { stages = append(stages, s) },
	}, func(ctx context.Context, ep Endpoint) error {
		if ep.CanonicalProtocol() == engine.ProtocolShadowTLSv3 {
			t.Fatal("Xray cascade tried unsupported shadowtls-v3")
		}
		if ep.CanonicalProtocol() == engine.ProtocolHysteria2 {
			return errors.New("udp blocked")
		}
		return nil // succeed on vless-reality-tcp
	})
	if err != nil {
		t.Fatalf("RunCascade failed: %v", err)
	}
	if res.Protocol != engine.ProtocolVLESSRealityTCP || len(res.Attempts) != 2 {
		t.Fatalf("unexpected cascade result: %+v", res)
	}
	if len(stages) < 4 || stages[0] != engine.StageResolving || stages[1] != engine.StageTryingHysteria2 || stages[2] != engine.StageCheckingVLESS {
		t.Fatalf("unexpected stages: %v", stages)
	}

	// Next attempt on same WiFi network must remember vless-reality-tcp first!
	cands, err := OrderedCandidates(CascadeOptions{
		Bundle:           bundle,
		HostID:           "node-4",
		NetworkKind:      NetworkWiFi,
		NetworkSignature: "wifi-home",
		EngineCaps:       xrayCaps,
		Memory:           mem,
	})
	if err != nil || cands[0].CanonicalProtocol() != engine.ProtocolVLESSRealityTCP {
		t.Fatalf("expected remembered vless-reality-tcp first, got %+v err=%v", cands, err)
	}

	// Expert Mode pinning: must NOT silently switch when pinned protocol fails!
	tried := 0
	_, err = RunCascade(context.Background(), CascadeOptions{
		Bundle:         bundle,
		HostID:         "node-4",
		NetworkKind:    NetworkMobile,
		EngineCaps:     xrayCaps,
		PinnedHostID:   "node-4",
		PinnedProtocol: engine.ProtocolVLESSRealityXHTTP,
	}, func(ctx context.Context, ep Endpoint) error {
		tried++
		if ep.CanonicalProtocol() != engine.ProtocolVLESSRealityXHTTP {
			t.Fatalf("pinned cascade tried %s", ep.CanonicalProtocol())
		}
		return errors.New("fail")
	})
	if !errors.Is(err, ErrCascadeExhausted) || tried != 1 {
		t.Fatalf("expected pinned cascade to fail after 1 try without fallback, tried=%d err=%v", tried, err)
	}

	// Pinning ShadowTLS on Xray must immediately return engine.ErrUnsupportedProtocol.
	_, err = OrderedCandidates(CascadeOptions{
		Bundle:         bundle,
		HostID:         "node-4",
		EngineCaps:     xrayCaps,
		PinnedHostID:   "node-4",
		PinnedProtocol: engine.ProtocolShadowTLSv3,
	})
	if !errors.Is(err, engine.ErrUnsupportedProtocol) {
		t.Fatalf("expected ErrUnsupportedProtocol, got %v", err)
	}
}
