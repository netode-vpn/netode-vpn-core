package cache

import "testing"

func TestNetworkSettingsRequestBoundary(t *testing.T) {
	for _, test := range []struct {
		op, params string
		valid      bool
	}{
		{"network_settings_status", `{}`, true},
		{"network_settings_status", `null`, false},
		{"set_network_lan", `{"expected_revision":0,"allow_lan":true}`, true},
		{"set_network_lan", `{"expected_revision":0,"allow_lan":false}`, true},
		{"set_network_lan", `{"expected_revision":0,"allow_lan":null}`, false},
		{"set_network_lan", `{"expected_revision":0,"allow_lan":"true"}`, false},
		{"set_network_mtu", `{"expected_revision":0,"mtu":0}`, true},
		{"set_network_mtu", `{"expected_revision":0,"mtu":1280}`, true},
		{"set_network_mtu", `{"expected_revision":0,"mtu":1500}`, true},
		{"set_network_mtu", `{"expected_revision":0,"mtu":1279}`, false},
		{"set_network_mtu", `{"expected_revision":0,"mtu":1501}`, false},
		{"set_network_mtu", `{"expected_revision":0,"mtu":null}`, false},
		{"set_network_mtu", `{"expected_revision":0,"mtu":"1400"}`, false},
		{"set_network_mtu", `{"expected_revision":-1,"mtu":1400}`, false},
		{"set_russian_sites_direct", `{"enabled":true}`, true},
		{"set_russian_sites_direct", `{"enabled":false}`, true},
		{"set_russian_sites_direct", `{"enabled":null}`, false},
		{"set_russian_sites_direct", `{"enabled":"false"}`, false},
		{"set_kill_switch_soft", `{"enabled":true}`, true},
		{"set_kill_switch_soft", `{"enabled":false}`, true},
		{"set_kill_switch_soft", `{}`, false},
		{"set_network_lan_proxy", `{"expected_revision":0,"enabled":true,"port":10808}`, true},
		{"set_network_lan_proxy", `{"expected_revision":2,"enabled":false,"port":1024}`, true},
		{"set_network_lan_proxy", `{"expected_revision":2,"enabled":true,"port":65535}`, true},
		{"set_network_lan_proxy", `{"expected_revision":0,"enabled":true,"port":1023}`, false},
		{"set_network_lan_proxy", `{"expected_revision":0,"enabled":true,"port":65536}`, false},
		{"set_network_lan_proxy", `{"expected_revision":0,"enabled":null,"port":10808}`, false},
		{"set_network_lan_proxy", `{"expected_revision":0,"enabled":true,"port":null}`, false},
		{"set_network_lan_proxy", `{"expected_revision":0,"enabled":true}`, false},
		{"set_network_lan_proxy", `{"expected_revision":0,"enabled":true,"port":10808,"extra":1}`, false},
		{"apply_network_settings", `{"expected_revision":1}`, true},
		{"apply_network_settings", `{"expected_revision":1,"mtu":1400}`, false},
	} {
		req := `{"v":2,"id":"network","op":"` + test.op + `","params":` + test.params + `}`
		if _, err := ParseRequest([]byte(req)); (err == nil) != test.valid {
			t.Errorf("%s: unexpected result %v", req, err)
		}
	}
}
