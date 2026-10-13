package profile

import (
	"encoding/json"
	"strings"
	"testing"
)

const labJSON = `{"server":"192.0.2.1","port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff","server_name":"example.com","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"abcd"}`

func TestComposeHasOnlyTunAndNoRemoteAPI(t *testing.T) {
	config, err := ComposeLab([]byte(labJSON))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(config), &fields); err != nil {
		t.Fatal(err)
	}
	if _, present := fields["experimental"]; present {
		t.Fatal("experimental API present")
	}
	var inbounds []map[string]any
	if err := json.Unmarshal(fields["inbounds"], &inbounds); err != nil {
		t.Fatal(err)
	}
	if len(inbounds) != 1 || inbounds[0]["type"] != "tun" {
		t.Fatal("non-TUN listener")
	}
	for _, prohibited := range []string{"mixed", "socks", "clash_api", "v2ray_api", "http_proxy", "rule_set", "insecure", "exclude_route"} {
		if strings.Contains(config, `"`+prohibited+`"`) {
			t.Fatalf("prohibited config: %s", prohibited)
		}
	}
}

func TestRejectProfileInjection(t *testing.T) {
	cases := []string{
		strings.Replace(labJSON, `"port":443`, `"port":443,"port":8443`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":443,"\u0070ort":8443`, 1),
		strings.Replace(labJSON, `"port":443`, `"Port":443`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":0`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":65536`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":443,"inbounds":[]`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":443,"flow":"unsupported"`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":443,"flow":null`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":443,"flow":1`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":443,"flow":"","flow":"xtls-rprx-vision"`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":null`, 1),
		strings.Replace(labJSON, `"port":443`, `"port":{}`, 1),
		strings.Replace(labJSON, `192.0.2.1`, `https://example.com`, 1),
		strings.Replace(labJSON, `192.0.2.1`, `node.example.com`, 1),
		strings.Replace(labJSON, `example.com`, `example.com/path`, 1),
		strings.Replace(labJSON, `example.com`, `-invalid.com`, 1),
		strings.Replace(labJSON, `00112233-4455-6677-8899-aabbccddeeff`, `invalid`, 1),
		strings.Replace(labJSON, `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`, strings.Repeat("!", 43), 1),
		strings.Replace(labJSON, `"short_id":"abcd"`, `"short_id":"abc"`, 1),
		strings.Replace(labJSON, `"short_id":"abcd"`, `"short_id":"zzzz"`, 1),
		strings.Replace(labJSON, `,"short_id":"abcd"`, ``, 1),
		labJSON + ` {}`,
		strings.Repeat(" ", MaxProfileBytes+1),
		`[]`,
	}
	for i, raw := range cases {
		if _, err := ComposeLab([]byte(raw)); err == nil {
			t.Errorf("invalid profile %d accepted", i)
		}
	}
}

func FuzzLabProfileNeverPanics(f *testing.F) {
	f.Add([]byte(labJSON))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = ComposeLab(raw) })
}

func TestFlowMatchesServerConfiguration(t *testing.T) {
	for _, flow := range []string{"", "xtls-rprx-vision"} {
		raw := strings.Replace(labJSON, `"port":443`, `"port":443,"flow":"`+flow+`"`, 1)
		config, err := ComposeLab([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct {
			Outbounds []struct {
				Flow string `json:"flow"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal([]byte(config), &parsed); err != nil {
			t.Fatal(err)
		}
		if len(parsed.Outbounds) != 1 || parsed.Outbounds[0].Flow != flow {
			t.Fatal("server flow was overridden")
		}
	}
}
