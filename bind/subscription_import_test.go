//go:build engine_singbox && with_quic

package netapi

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/experimental/libbox"
)

func TestClassicTunnelConfigPassesSingBoxValidation(t *testing.T) {
	const uuid = "00112233-4455-6677-8899-aabbccddeeff"
	vmess := base64.RawStdEncoding.EncodeToString([]byte(`{"add":"node.example.org","port":443,"id":"` + uuid + `","net":"tcp"}`))
	endpoints := []string{
		"vless://" + uuid + "@node.example.org:443?security=tls",
		"vmess://" + vmess,
		"trojan://password@node.example.org:443",
		"ss://aes-256-gcm:password@node.example.org:443",
		"hysteria2://password@node.example.org:443",
	}
	// tuic:// is intentionally skipped per D26/D27 and must not break valid entries.
	input := []byte(strings.Join(append(append([]string{}, endpoints...), "tuic://"+uuid+":password@node.example.org:443"), "\n"))
	for i := range endpoints {
		config, err := ComposeClassicSubscription(input, i)
		if err != nil {
			t.Fatalf("endpoint %d was not composed: %v", i, err)
		}
		if err := libbox.CheckConfig(config); err != nil {
			t.Fatalf("endpoint %d rejected by sing-box: %v", i, err)
		}
	}
	if _, err := ComposeClassicSubscription(input, len(endpoints)); err == nil {
		t.Fatal("expected skipped tuic:// index to be out of range")
	}
}
