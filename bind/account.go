//go:build engine_singbox

package netapi

import "netode.local/netcore/common/account"

func ValidateAccountSnapshot(raw []byte, expectedAccount, thumb string, now int64) ([]byte, error) {
	if _, err := account.Decode(raw, expectedAccount, thumb, now); err != nil {
		return nil, err
	}
	return append([]byte(nil), raw...), nil
}
func ValidateEmailReceipt(raw []byte, expectedAccount, thumb, operation string) ([]byte, error) {
	if _, err := account.DecodeReceipt(raw, expectedAccount, thumb, operation); err != nil {
		return nil, err
	}
	return append([]byte(nil), raw...), nil
}
