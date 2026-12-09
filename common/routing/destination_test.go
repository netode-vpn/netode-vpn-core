package routing

import (
	"errors"
	"reflect"
	"testing"
)

func TestDestinationNormalization(t *testing.T) {
	tests := []struct {
		kind        Kind
		input, want string
	}{
		{Domain, "  EXAMPLE.COM. ", "example.com"},
		{Suffix, "Пример。РФ。", "xn--e1afmkfd.xn--p1ai"},
		{IP, "192.0.2.24/24", "192.0.2.0/24"},
		{IP, "192.0.2.24/32", "192.0.2.24"},
		{IP, "2001:0DB8:0000::1", "2001:db8::1"},
		{IP, "2001:db8::a1/64", "2001:db8::/64"},
		{IP, "::ffff:192.0.2.24/120", "192.0.2.0/24"},
		{IP, "::ffff:192.0.2.24", "192.0.2.24"},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			result, err := PreviewDestination(DestinationRule{test.kind, test.input, VPN}, nil, true)
			want := DestinationRule{test.kind, test.want, VPN}
			if err != nil || result.Rule != want || result.StrictBlocked || len(result.Conflicts) != 0 {
				t.Fatalf("got %+v, %v; want %+v", result, err, want)
			}
		})
	}
}

func TestDestinationRejectsInvalidInput(t *testing.T) {
	tests := []DestinationRule{
		{Domain, "https://example.com", VPN},
		{Suffix, "*.example.com", Direct},
		{Domain, ".example.com", VPN},
		{Domain, "example.com..", VPN},
		{Domain, "example.com:443", VPN},
		{Domain, "foo_bar.example.com", VPN},
		{Domain, "192.0.2.24", VPN},
		{Domain, "127.1", VPN},
		{Domain, "127.0x1", VPN},
		{IP, "fe80::1%wlan0", VPN},
		{IP, "192.0.2.1/33", VPN},
		{IP, "192.000.2.1", VPN},
		{IP, "::ffff:192.0.2.1/80", VPN},
		{IP, "example.com", VPN},
		{Kind("regex"), "example.com", VPN},
		{Domain, "example.com", Action("block")},
		{Domain, "example.\xffcom", VPN},
	}
	for _, rule := range tests {
		if _, err := PreviewDestination(rule, nil, false); !errors.Is(err, ErrInvalidDestinationRule) {
			t.Errorf("%+v: expected invalid rule, got %v", rule, err)
		}
	}
}

func TestDestinationConflictPreview(t *testing.T) {
	existing := []DestinationRule{
		{Domain, "PAY.example.com.", Direct},
		{Suffix, "example.com", VPN},
		{Domain, "badexample.com", VPN},
		{Domain, "inner.pay.example.com", VPN},
		{IP, "192.0.2.0/24", VPN},
		{IP, "2001:db8::/48", VPN},
	}
	tests := []struct {
		rule DestinationRule
		want []Conflict
	}{
		{DestinationRule{Domain, "pay.example.com", Direct}, []Conflict{{0, Duplicate}, {1, OppositeAction}}},
		{DestinationRule{Suffix, "PAY.example.com", Direct}, []Conflict{{1, OppositeAction}, {3, OppositeAction}}},
		{DestinationRule{Suffix, "example.com", Direct}, []Conflict{{1, OppositeAction}, {3, OppositeAction}}},
		{DestinationRule{IP, "::ffff:192.0.2.4", Direct}, []Conflict{{4, OppositeAction}}},
		{DestinationRule{IP, "2001:db8::dead/64", Direct}, []Conflict{{5, OppositeAction}}},
		{DestinationRule{IP, "192.0.3.7", Direct}, []Conflict{}},
	}
	snapshot := append([]DestinationRule(nil), existing...)
	for _, test := range tests {
		result, err := PreviewDestination(test.rule, existing, true)
		if err != nil || !reflect.DeepEqual(result.Conflicts, test.want) || !result.StrictBlocked {
			t.Errorf("%+v: got %+v, %v; want conflicts %v and strict restriction", test.rule, result, err, test.want)
		}
	}
	result, err := PreviewDestination(tests[0].rule, existing, false)
	if err != nil || result.StrictBlocked || !reflect.DeepEqual(existing, snapshot) {
		t.Fatalf("preview changed policy or blocked compatibility mode: %+v, %v", result, err)
	}
}
