package profile

import "strings"

// SubscriptionVariant is a signed scope boundary, not a display label.
func SubscriptionVariant(id string) (string, bool) {
	if len(id) < 1 || len(id) > 10 || id[0] == '0' {
		return "", false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return "singbox-sub-" + id + "-v1", true
}

func VariantSubscription(variant string) (string, bool) {
	if !strings.HasPrefix(variant, "singbox-sub-") || !strings.HasSuffix(variant, "-v1") {
		return "", false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(variant, "singbox-sub-"), "-v1")
	expected, ok := SubscriptionVariant(id)
	return id, ok && expected == variant
}

func GuestVariant(variant string) bool {
	id, ok := strings.CutPrefix(variant, "singbox-guest-")
	if !ok {
		return false
	}
	_, ok = VariantSubscription("singbox-sub-" + id)
	return ok
}
