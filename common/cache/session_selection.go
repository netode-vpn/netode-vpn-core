package cache

import (
	"encoding/base64"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
)

// SessionSelection is committed with the profile in the SAME encrypted update.
// It lets the separate session journal recover an interrupted final token save.
// OperationTag is a digest; refresh/access tokens never enter this receipt.
type SessionSelection struct {
	OperationTag   string `json:"operation_tag"`
	Session        string `json:"session"`
	SubscriptionID string `json:"subscription_id"`
}

func validSessionSelection(p SessionSelection) bool {
	_, ok := profile.SubscriptionVariant(p.SubscriptionID)
	for _, value := range []string{p.OperationTag, p.Session} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil || len(raw) != 32 || len(value) != 43 {
			return false
		}
	}
	return ok
}

func matchesSessionSelection(p SessionSelection, scope envelope.Scope) bool {
	variant, ok := profile.SubscriptionVariant(p.SubscriptionID)
	return validSessionSelection(p) && ok && variant == scope.ProfileVariant
}
