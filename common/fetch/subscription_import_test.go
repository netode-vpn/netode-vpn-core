package fetch

import (
	"context"
	"encoding/base64"
	"net/netip"
	"testing"
)

func TestSubscriptionHostAuthorizationRequiresExactHTTPSPath(t *testing.T) {
	m := Manifest{V: 1, Edges: []Edge{{ID: "api", ServerName: "api.example.com",
		Addresses: []string{"203.0.113.11"}, Pins: []string{base64.RawURLEncoding.EncodeToString(make([]byte, 32))}}},
		SubscriptionHosts: []string{"legacy.example.com", "sub.example.com"}}
	source := "https://legacy.example.com/sub/user_a/key-b"
	r := MobileRequest{GuestSource: source}
	if m.AuthorizeGuestSource(&r) != nil || r.guestToken != "user_a/key-b" {
		t.Fatal("authorized historical link rejected")
	}
	for _, bad := range []string{
		source + "?", source + "#", source + "/sing-box", "http://legacy.example.com/sub/user_a/key-b",
		"https://legacy.example.com:8443/sub/user_a/key-b", "https://legacy.example.com./sub/user_a/key-b",
		"https://legacy.example.com.other.example/sub/user_a/key-b", "https://user@legacy.example.com/sub/user_a/key-b",
		"https://legacy.example.com/sub/%75ser_a/key-b", "https://legacy.example.com/sub/../key-b",
	} {
		if m.SubscriptionToken(bad) != "" {
			t.Error("unexpected guest classification", bad)
		}
	}
	digest, err := IdentityDigest(m)
	if err != nil {
		t.Fatal(err)
	}
	m.SubscriptionHosts[0], m.SubscriptionHosts[1] = m.SubscriptionHosts[1], m.SubscriptionHosts[0]
	if reordered, _ := IdentityDigest(m); reordered != digest {
		t.Fatal("reordering changed the signed identity")
	}
	m.SubscriptionHosts = nil
	if legacy, _ := IdentityDigest(m); legacy == digest || m.SubscriptionToken(source) != "" {
		t.Fatal("hosts were not bound to the root authorization")
	}
}

func TestSubscriptionDownloadRejectsLocalSourcesBeforeOpeningSocket(t *testing.T) {
	for _, input := range []string{"file:///sample", "https://127.0.0.1/mock", "https://[::1]/mock",
		"https://100.64.1.1/mock", "https://198.51.100.1/mock", "https://198.18.0.5/mock", "https://router.local/mock", "http://provider.example.com/mock"} {
		if _, err := DownloadSubscription(context.Background(), input, false, nil); err != ErrPolicy {
			t.Error("source should be rejected at URL parsing", input, err)
		}
		if _, err := DownloadSubscriptionWithOptions(context.Background(), input, false, nil, true); err != ErrPolicy {
			t.Error("viaTunnel must still reject local/FakeIP literal URLs", input, err)
		}
	}
}

func TestAllowedSubscriptionDialIPFakeIPPolicy(t *testing.T) {
	fakeIP := netip.MustParseAddr("198.18.0.42")
	loopback := netip.MustParseAddr("127.0.0.1")
	privateIP := netip.MustParseAddr("10.0.0.5")
	publicIP := netip.MustParseAddr("1.1.1.1")

	if allowedSubscriptionDialIP(fakeIP, "sub.example.com", false) {
		t.Fatal("FakeIP must not be allowed for direct protected dial")
	}
	if !allowedSubscriptionDialIP(fakeIP, "sub.example.com", true) {
		t.Fatal("FakeIP must be allowed for public DNS host when viaTunnel=true")
	}
	if allowedSubscriptionDialIP(fakeIP, "198.18.0.42", true) {
		t.Fatal("FakeIP literal host must never be allowed even when viaTunnel=true")
	}
	if allowedSubscriptionDialIP(fakeIP, "router.local", true) {
		t.Fatal("local hostname must never be allowed even when viaTunnel=true")
	}
	if allowedSubscriptionDialIP(loopback, "sub.example.com", true) || allowedSubscriptionDialIP(privateIP, "sub.example.com", true) {
		t.Fatal("loopback/RFC1918 must always be blocked")
	}
	if !allowedSubscriptionDialIP(publicIP, "sub.example.com", false) {
		t.Fatal("public IP should be allowed")
	}
}

func TestDecodeProfileTitleHandlesBase64AndRejectsUnsafeTitles(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"base64:TmV0b2RlIFZQTg==", "Netode VPN"},
		{"BASE64:TmV0b2RlIFZQTg", "Netode VPN"},
		{"base64:" + base64.StdEncoding.EncodeToString([]byte("Мой VPN")), "Мой VPN"},
		{"  Plain Title  ", "Plain Title"},
		{"base64:!!!not-base64!!!", ""},
		{"base64:" + base64.StdEncoding.EncodeToString([]byte("bad\ntitle")), ""},
		{"base64:" + base64.StdEncoding.EncodeToString([]byte("bidi\u202Eattack")), ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := decodeProfileTitle(tc.in); got != tc.want {
			t.Errorf("decodeProfileTitle(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
