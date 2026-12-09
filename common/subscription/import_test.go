package subscription

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestImportsSanitizedEndpointsFromSupportedFormats(t *testing.T) {
	const uuid = "00112233-4455-6677-8899-aabbccddeeff"
	link := "vless://" + uuid + "@vpn.example.com:443?security=tls&sni=vpn.example.com#Europe"
	vmess := "vmess://" + base64.RawStdEncoding.EncodeToString([]byte(`{"add":"vpn.example.com","port":"443","id":"`+uuid+`","net":"tcp"}`))
	uris := strings.Join([]string{
		link, vmess, "trojan://password@vpn.example.com:443", "ss://aes-256-gcm:password@vpn.example.com:443",
		"hysteria2://password@vpn.example.com:443", "tuic://" + uuid + ":password@vpn.example.com:443",
		"trojan://skipped@vpn.example.com:443?allowInsecure=1",
	}, "\n")
	tests := []struct {
		data string
		want int
		skip int
	}{
		{link, 1, 0}, {uris, 6, 1}, {base64.StdEncoding.EncodeToString([]byte(uris)), 6, 1},
		{`{"outbounds":[{"type":"trojan","server":"vpn.example.com","server_port":443,"password":"fictional",
		          "tls":{"enabled":true},"bind_interface":"ignored-device"},{"type":"direct"}],
		      "inbounds":[{"type":"socks","tag":"ignored-listener"}],"route":{"rule_set":[{"url":"ignored-remote"}]}}`, 1, 1},
		{"proxies:\n  - {name: Europe, type: ss, server: vpn.example.com, port: 443, cipher: aes-256-gcm, password: fictional}\n" +
			"proxy-providers:\n  ignored-remote: {type: http, url: 'https://bad.example.com'}\n", 1, 0},
	}
	for i, test := range tests {
		got, err := ParseImport([]byte(test.data))
		if err != nil || len(got.Endpoints) != test.want || got.Skipped != test.skip {
			t.Fatalf("case %d: endpoints=%d skipped=%d err=%v", i, len(got.Endpoints), got.Skipped, err)
		}
		config, err := ComposeImport([]byte(test.data), 0)
		if err != nil || !strings.Contains(config, `"type":"tun"`) || strings.Contains(config, "ignored-") {
			t.Fatalf("case %d: composition failed or leaked a source field", i)
		}
	}
}

func TestMalformedProfilesDoNotBecomeTunnelConfigs(t *testing.T) {
	for i, raw := range []string{
		`{"outbounds":[],"outbounds":[{}]}`,
		"proxies: &base [{name: base}]\ncopy: *base\n",
		"proxies: []\n---\nproxies: []",
		"trojan://password@127.0.0.1:443",
		"trojan://password@vpn.example.com:443?type=ws",
		`{"outbounds":[{"type":"trojan","server":"vpn.example.com","server_port":443,"password":"fictional","tls":{"enabled":true,"certificate_path":"/unused"}}]}`,
		strings.Repeat("x://\n", maxImportedEndpoints+1),
	} {
		if _, err := ParseImport([]byte(raw)); err == nil {
			t.Fatalf("accepted malformed input %d", i)
		}
	}
}
