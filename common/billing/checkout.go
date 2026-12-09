package billing

import (
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"strings"
)

const CheckoutOrigin = "https://vpn.netode.xyz"

type CheckoutLink struct {
	V       int    `json:"v"`
	ID      string `json:"checkout_id"`
	Created int64  `json:"created_at"`
	Expires int64  `json:"expires_at"`
	URL     string `json:"url"`
}
type CheckoutStatus struct {
	V            int     `json:"v"`
	Account      string  `json:"account_scope"`
	Thumb        string  `json:"device_key_thumbprint"`
	Observed     int64   `json:"observed_at"`
	ID           string  `json:"checkout_id"`
	Phase        string  `json:"phase"`
	Received     bool    `json:"payment_received"`
	Amount       int64   `json:"amount_minor"`
	Currency     string  `json:"currency"`
	Subscription *string `json:"subscription_id"`
}

func CheckoutURL(value string) bool {
	prefix := CheckoutOrigin + "/checkout#token="
	return strings.HasPrefix(value, prefix) && Opaque(strings.TrimPrefix(value, prefix))
}
func DecodeCheckoutLink(raw []byte, now int64) (CheckoutLink, error) {
	var v CheckoutLink
	if len(raw) > 2048 || envelope.DecodeStrict(raw, &v) != nil || envelope.ExactMembers(raw, "v", "checkout_id", "created_at", "expires_at", "url") != nil || v.V != 1 || !Opaque(v.ID) || v.Created < 1 || v.Created > now+5 || v.Expires != v.Created+120 || v.Expires <= now || !CheckoutURL(v.URL) {
		return v, ErrSnapshot
	}
	return v, nil
}
func DecodeCheckoutStatus(raw []byte, account, thumb string, now int64) (CheckoutStatus, error) {
	var v CheckoutStatus
	if len(raw) > 4096 || envelope.DecodeStrict(raw, &v) != nil || !members(raw, "subscription_id", "v", "account_scope", "device_key_thumbprint", "observed_at", "checkout_id", "phase", "payment_received", "amount_minor", "currency", "subscription_id") || v.V != 1 || v.Account != account || v.Thumb != thumb || account == "" || thumb == "" || v.Observed < 1 || v.Observed > now+5 || v.Observed < now-300 || !Opaque(v.ID) || v.Amount < 1 || v.Amount > 2000000000 || v.Currency != "RUB" && v.Currency != "EUR" {
		return v, ErrSnapshot
	}
	if v.Subscription != nil {
		if _, ok := profile.SubscriptionVariant(*v.Subscription); !ok {
			return v, ErrSnapshot
		}
	}
	switch v.Phase {
	case "active":
		if !v.Received || v.Subscription == nil {
			return v, ErrSnapshot
		}
	case "activation_pending":
		if !v.Received {
			return v, ErrSnapshot
		}
	case "awaiting_confirmation", "awaiting_payment", "expired", "failed":
		if v.Received {
			return v, ErrSnapshot
		}
	case "reconcile":
	default:
		return v, ErrSnapshot
	}
	return v, nil
}
