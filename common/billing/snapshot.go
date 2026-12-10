// Package billing validates display-only prices and calculations. It cannot
// install a profile, create a payment or grant a subscription.
package billing

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
)

var ErrSnapshot = errors.New("BILLING_RESPONSE_REJECTED")

type Price struct {
	Method   string `json:"method"`
	Currency string `json:"currency"`
	Amount   int64  `json:"amount_minor"`
}
type Plan struct {
	ID      string  `json:"id"`
	Days    int     `json:"days"`
	Devices int     `json:"devices"`
	Prices  []Price `json:"prices"`
}
type Catalog struct {
	V        int    `json:"v"`
	Account  string `json:"account_scope"`
	Thumb    string `json:"device_key_thumbprint"`
	Observed int64  `json:"observed_at"`
	Expires  int64  `json:"expires_at"`
	Revision string `json:"revision"`
	Plans    []Plan `json:"plans"`
}
type Quote struct {
	V              int     `json:"v"`
	Account        string  `json:"account_scope"`
	Thumb          string  `json:"device_key_thumbprint"`
	Observed       int64   `json:"observed_at"`
	Expires        int64   `json:"expires_at"`
	Revision       string  `json:"catalog_revision"`
	PlanID         string  `json:"plan_id"`
	Method         string  `json:"payment_method"`
	Currency       string  `json:"currency"`
	Amount         int64   `json:"amount_minor"`
	Days           int     `json:"days"`
	Devices        int     `json:"devices"`
	Subscription   *string `json:"subscription_id"`
	Action         string  `json:"action"`
	PaidUntil      int64   `json:"estimated_paid_until"`
	PaymentCreated bool    `json:"payment_created"`
	ID             string  `json:"quote_id"`
}

func Opaque(value string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32 && len(value) == 43
}
func PlanDays(id string) int {
	return map[string]int{"vpn_1d": 1, "vpn_1w": 7, "vpn_1m": 30, "vpn_3m": 90, "vpn_6m": 180}[id]
}
func MethodCurrency(method string) string {
	return map[string]string{"card_rub": "RUB", "sbp": "RUB", "crypto": "EUR", "balance": "EUR"}[method]
}
func validPrice(p Price) bool {
	return MethodCurrency(p.Method) == p.Currency && p.Currency != "" && p.Amount > 0 && p.Amount <= 2000000000
}
func context(v int, actualAccount, actualThumb, account, thumb string, observed, expires, now, ttl int64) bool {
	return v == 1 && account != "" && thumb != "" && actualAccount == account && actualThumb == thumb && observed > 0 && observed <= now+5 && expires > now && expires == observed+ttl
}
func members(raw []byte, nullable string, names ...string) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != len(names) {
		return false
	}
	for _, name := range names {
		value, ok := m[name]
		if !ok || name != nullable && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
	}
	return true
}
func DecodeCatalog(raw []byte, account, thumb string, now int64) (Catalog, error) {
	var value Catalog
	if len(raw) == 0 || len(raw) > 16384 || envelope.DecodeStrict(raw, &value) != nil || !members(raw, "", "v", "account_scope", "device_key_thumbprint", "observed_at", "expires_at", "revision", "plans") || !context(value.V, value.Account, value.Thumb, account, thumb, value.Observed, value.Expires, now, 300) || !Opaque(value.Revision) || len(value.Plans) < 1 || len(value.Plans) > 5 {
		return value, ErrSnapshot
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	var plans []json.RawMessage
	_ = json.Unmarshal(fields["plans"], &plans)
	seen := map[string]bool{}
	for i, p := range value.Plans {
		if !members(plans[i], "", "id", "days", "devices", "prices") || PlanDays(p.ID) == 0 || p.Days != PlanDays(p.ID) || p.Devices < 1 || p.Devices > 100 || p.Prices == nil || len(p.Prices) > 4 || seen[p.ID] {
			return value, ErrSnapshot
		}
		seen[p.ID] = true
		_ = json.Unmarshal(plans[i], &fields)
		var prices []json.RawMessage
		_ = json.Unmarshal(fields["prices"], &prices)
		methods := map[string]bool{}
		for j, price := range p.Prices {
			if !members(prices[j], "", "method", "currency", "amount_minor") || !validPrice(price) || methods[price.Method] {
				return value, ErrSnapshot
			}
			methods[price.Method] = true
		}
	}
	return value, nil
}
func DecodeQuote(raw []byte, account, thumb string, now int64) (Quote, error) {
	var v Quote
	if len(raw) == 0 || len(raw) > 8192 || envelope.DecodeStrict(raw, &v) != nil || !members(raw, "subscription_id", "v", "account_scope", "device_key_thumbprint", "observed_at", "expires_at", "catalog_revision", "plan_id", "payment_method", "currency", "amount_minor", "days", "devices", "subscription_id", "action", "estimated_paid_until", "payment_created", "quote_id") || !context(v.V, v.Account, v.Thumb, account, thumb, v.Observed, v.Expires, now, 120) || !Opaque(v.Revision) || !Opaque(v.ID) || PlanDays(v.PlanID) == 0 || v.Days != PlanDays(v.PlanID) || v.Devices < 1 || v.Devices > 100 || !validPrice(Price{v.Method, v.Currency, v.Amount}) || v.PaidUntil < v.Observed+int64(v.Days)*86400 || v.PaidUntil > 253402300799 || v.PaymentCreated {
		return v, ErrSnapshot
	}
	if v.Subscription == nil {
		if v.Action != "purchase" {
			return v, ErrSnapshot
		}
	} else {
		if _, ok := profile.SubscriptionVariant(*v.Subscription); !ok || v.Action != "renew" && v.Action != "upgrade" {
			return v, ErrSnapshot
		}
	}
	return v, nil
}
