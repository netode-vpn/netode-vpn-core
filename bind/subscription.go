package netapi

import "netode.local/netcore/common/subscription"

// ValidateSubscriptionSnapshot is display-only; no cache/profile transaction occurs.
func ValidateSubscriptionSnapshot(raw []byte, account, thumb string, now int64) ([]byte, error) {
	if _, err := subscription.Decode(raw, account, thumb, now); err != nil {
		return nil, err
	}
	return append([]byte(nil), raw...), nil
}

func ValidateSubscriptionInventory(raw []byte, account, thumb string, now int64) ([]byte, error) {
	if _, err := subscription.DecodeInventory(raw, account, thumb, now); err != nil {
		return nil, err
	}
	return append([]byte(nil), raw...), nil
}
