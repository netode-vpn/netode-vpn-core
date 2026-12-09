package fetch

import "netode.local/netcore/common/envelope"

func ValidateGoogleLink(raw []byte) error {
	var receipt struct {
		Version int    `json:"v"`
		Status  string `json:"status"`
	}
	if envelope.ExactMembers(raw, "v", "status") != nil || envelope.DecodeStrict(raw, &receipt) != nil ||
		receipt.Version != 1 || receipt.Status != "linked" {
		return ErrPolicy
	}
	return nil
}
