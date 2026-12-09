package fetch

import (
	"regexp"

	"netode.local/netcore/common/envelope"
)

var closureID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

func accountCloseSubmit(operation string) bool {
	switch operation {
	case "account_close_password", "account_close_google", "account_close_telegram":
		return true
	}
	return false
}

func ValidateAccountClosure(raw []byte) error {
	var receipt struct {
		V         int    `json:"v"`
		Status    string `json:"status"`
		RequestID string `json:"request_id"`
	}
	if envelope.ExactMembers(raw, "v", "status", "request_id") != nil ||
		envelope.DecodeStrict(raw, &receipt) != nil || receipt.V != 1 ||
		receipt.Status != "pending" || !closureID.MatchString(receipt.RequestID) {
		return ErrPolicy
	}
	return nil
}

func ValidateAccountClosurePoll(raw []byte) error {
	var reply struct {
		V      int    `json:"v"`
		Status string `json:"status"`
	}
	if envelope.ExactMembers(raw, "v", "status") != nil ||
		envelope.DecodeStrict(raw, &reply) != nil || reply.V != 1 {
		return ErrPolicy
	}
	switch reply.Status {
	case "pending", "approved", "denied", "expired":
		return nil
	}
	return ErrPolicy
}
