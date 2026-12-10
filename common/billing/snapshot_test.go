package billing

import (
	"encoding/json"
	"strings"
	"testing"
)

func fixtures() (Catalog, Quote) {
	catalog := Catalog{V: 1, Account: "12", Thumb: "device", Observed: 1000, Expires: 1300, Revision: strings.Repeat("A", 43), Plans: []Plan{}}
	for _, id := range []string{"vpn_1m", "vpn_3m", "vpn_6m"} {
		catalog.Plans = append(catalog.Plans, Plan{id, PlanDays(id), 2, []Price{{"sbp", "RUB", 49900}}})
	}
	sub := "5"
	quote := Quote{1, "12", "device", 1000, 1120, catalog.Revision, "vpn_1m", "sbp", "RUB", 49900, 30, 2, &sub, "renew", 1000 + 30*86400, false, strings.Repeat("A", 43)}
	return catalog, quote
}
func TestBoundedIdentityFreshnessAndNoPayment(t *testing.T) {
	c, q := fixtures()
	raw, _ := json.Marshal(c)
	qr, _ := json.Marshal(q)
	if _, err := DecodeCatalog(raw, "12", "device", 1001); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeQuote(qr, "12", "device", 1001); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		account, thumb string
		now            int64
	}{{"other", "device", 1001}, {"12", "other", 1001}, {"12", "device", 1300}, {"12", "device", 900}} {
		if _, err := DecodeCatalog(raw, test.account, test.thumb, test.now); err == nil {
			t.Fatal("catalog identity or time admitted")
		}
		if _, err := DecodeQuote(qr, test.account, test.thumb, test.now); err == nil {
			t.Fatal("quote identity or time admitted")
		}
	}
	q.PaymentCreated = true
	qr, _ = json.Marshal(q)
	if _, err := DecodeQuote(qr, "12", "device", 1001); err == nil {
		t.Fatal("payment claim admitted")
	}
}
func TestCatalogRejectsCorruptPricesAndDuplicates(t *testing.T) {
	for _, mutation := range []func(*Catalog){
		func(c *Catalog) { c.Plans[0].Prices[0].Amount = 0 },
		func(c *Catalog) { c.Plans[0].Prices[0].Currency = "EUR" },
		func(c *Catalog) { c.Plans[0].Prices = append(c.Plans[0].Prices, c.Plans[0].Prices[0]) },
		func(c *Catalog) { c.Plans[1].ID = c.Plans[0].ID },
		func(c *Catalog) { c.Plans[0].Prices = nil },
	} {
		c, _ := fixtures()
		mutation(&c)
		raw, _ := json.Marshal(c)
		if _, err := DecodeCatalog(raw, "12", "device", 1001); err == nil {
			t.Fatal("corrupt catalog accepted")
		}
	}
	c, _ := fixtures()
	c.Plans[0].Prices = []Price{}
	raw, _ := json.Marshal(c)
	if _, err := DecodeCatalog(raw, "12", "device", 1001); err != nil {
		t.Fatal("disabled method list rejected", err)
	}
}
func TestQuoteRejectsAmbiguousJsonAndInconsistentTarget(t *testing.T) {
	_, q := fixtures()
	q.Subscription = nil
	q.Action = "purchase"
	raw, _ := json.Marshal(q)
	if _, err := DecodeQuote(raw, "12", "device", 1001); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(string(raw), `"payment_created":false`, `"payment_created":null`, 1),
		strings.Replace(string(raw), `"amount_minor":49900`, `"amount_minor":49900,"amount_minor":1`, 1),
		strings.Replace(string(raw), `"subscription_id":null`, `"subscription_id":"01"`, 1),
		strings.Replace(string(raw), `"action":"purchase"`, `"action":"renew"`, 1),
	} {
		if _, err := DecodeQuote([]byte(bad), "12", "device", 1001); err == nil {
			t.Fatal("invalid quote accepted")
		}
	}
}

func TestShortPlansDayAndWeekAccepted(t *testing.T) {
	c := Catalog{V: 1, Account: "12", Thumb: "device", Observed: 1000, Expires: 1300, Revision: strings.Repeat("A", 43)}
	for _, id := range []string{"vpn_1d", "vpn_1w", "vpn_1m", "vpn_3m", "vpn_6m"} {
		c.Plans = append(c.Plans, Plan{id, PlanDays(id), 2, []Price{{"sbp", "RUB", 2000}}})
	}
	raw, _ := json.Marshal(c)
	decoded, err := DecodeCatalog(raw, "12", "device", 1001)
	if err != nil {
		t.Fatalf("5-plan catalog rejected: %v", err)
	}
	if len(decoded.Plans) != 5 || decoded.Plans[0].ID != "vpn_1d" || decoded.Plans[0].Days != 1 || decoded.Plans[1].ID != "vpn_1w" || decoded.Plans[1].Days != 7 {
		t.Fatalf("unexpected decoded plans: %+v", decoded.Plans)
	}
	sub := "5"
	q1d := Quote{1, "12", "device", 1000, 1120, c.Revision, "vpn_1d", "sbp", "RUB", 2000, 1, 2, &sub, "renew", 1000 + 86400, false, strings.Repeat("A", 43)}
	qr, _ := json.Marshal(q1d)
	if _, err := DecodeQuote(qr, "12", "device", 1001); err != nil {
		t.Fatalf("1d quote rejected: %v", err)
	}
}
