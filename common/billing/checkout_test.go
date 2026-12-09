package billing

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCheckoutLinkRestrictsOriginAndLease(t *testing.T) {
	id := strings.Repeat("A", 43)
	v := CheckoutLink{1, id, 1000, 1120, CheckoutOrigin + "/checkout#token=" + id}
	raw, _ := json.Marshal(v)
	if _, err := DecodeCheckoutLink(raw, 1001); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"https://evil.test/checkout#token=" + id, CheckoutOrigin + ".evil.test/checkout#token=" + id, CheckoutOrigin + "/checkout?token=" + id, CheckoutOrigin + "/checkout#token=" + id + "&next=x", CheckoutOrigin + "/checkout#token=" + strings.Repeat("B", 43)} {
		bad := v
		bad.URL = url
		raw, _ = json.Marshal(bad)
		if _, err := DecodeCheckoutLink(raw, 1001); err == nil {
			t.Fatal("unsafe link accepted", url)
		}
	}
	raw, _ = json.Marshal(v)
	for _, now := range []int64{994, 1120, 1200} {
		if _, err := DecodeCheckoutLink(raw, now); err == nil {
			t.Fatal("bad lease", now)
		}
	}
	if _, err := DecodeCheckoutLink(append(raw[:len(raw)-1], []byte(`,"v":1}`)...), 1001); err == nil {
		t.Fatal("duplicate accepted")
	}
}

func TestCheckoutStatusCannotGrantFromReturnOrWrongIdentity(t *testing.T) {
	sub := "5"
	v := CheckoutStatus{1, "12", "device", 1000, strings.Repeat("A", 43), "active", true, 49900, "RUB", &sub}
	raw, _ := json.Marshal(v)
	if _, err := DecodeCheckoutStatus(raw, "12", "device", 1001); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		account, thumb string
		now            int64
	}{{"13", "device", 1001}, {"12", "other", 1001}, {"12", "device", 1301}, {"12", "device", 994}} {
		if _, err := DecodeCheckoutStatus(raw, test.account, test.thumb, test.now); err == nil {
			t.Fatal("wrong context accepted")
		}
	}
	for _, test := range []struct {
		phase  string
		paid   bool
		target *string
	}{{"active", false, &sub}, {"active", true, nil}, {"activation_pending", false, &sub}, {"awaiting_payment", true, &sub}, {"browser_return", true, &sub}} {
		bad := v
		bad.Phase = test.phase
		bad.Received = test.paid
		bad.Subscription = test.target
		raw, _ = json.Marshal(bad)
		if _, err := DecodeCheckoutStatus(raw, "12", "device", 1001); err == nil {
			t.Fatal("unconfirmed success accepted")
		}
	}
	raw, _ = json.Marshal(v)
	raw = []byte(strings.Replace(string(raw), `"payment_received":true`, `"payment_received":null`, 1))
	if _, err := DecodeCheckoutStatus(raw, "12", "device", 1001); err == nil {
		t.Fatal("null accepted")
	}
}
