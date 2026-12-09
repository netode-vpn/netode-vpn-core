package fetch_test

import (
	"encoding/json"
	"netode.local/netcore/common/fetch"
	"strings"
	"testing"
)

func TestCheckoutRequestsHaveFixedTypedFields(t *testing.T) {
	for _, op := range []string{"checkout_link", "checkout_resume", "checkout_status"} {
		r := fetch.MobileRequest{Operation: op, Access: "private-test-access", Idempotency: "abcdefghijklmnop"}
		if op == "checkout_link" {
			r.QuoteID = strings.Repeat("A", 43)
		} else {
			r.CheckoutID = strings.Repeat("A", 43)
		}
		if op == "checkout_status" {
			r.Idempotency = ""
		}
		raw, _ := json.Marshal(r)
		if _, err := fetch.ParseMobile(raw); err != nil {
			t.Fatal(op, err)
		}
		var fields map[string]any
		_ = json.Unmarshal(raw, &fields)
		for _, extra := range []string{"url", "redirect_uri", "payment_id", "amount_minor", "password"} {
			fields[extra] = "override"
			bad, _ := json.Marshal(fields)
			if _, err := fetch.ParseMobile(bad); err == nil {
				t.Fatal("override accepted", extra)
			}
			delete(fields, extra)
		}
		r.Access = ""
		raw, _ = json.Marshal(r)
		if _, err := fetch.ParseMobile(raw); err == nil {
			t.Fatal("missing access accepted")
		}
	}
}
