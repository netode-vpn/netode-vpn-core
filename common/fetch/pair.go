package fetch

import (
	"regexp"

	"netode.local/netcore/common/envelope"
)

var manualPairCode = regexp.MustCompile(`^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{5}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{5}$`)
var pairDisplayCode = regexp.MustCompile(`^[0-9]{6}$`)

func pairCredentialValid(mode, code string) bool {
	return (mode == "qr" && mobileSecret(code)) || (mode == "manual" && manualPairCode.MatchString(code))
}

func ValidatePairClaim(raw []byte) error {
	var claim struct {
		V       int    `json:"v"`
		Request string `json:"request_id"`
		Code    string `json:"display_code"`
		Expires int    `json:"expires_in"`
		Poll    int    `json:"interval"`
	}
	if envelope.ExactMembers(raw, "v", "request_id", "display_code", "expires_in", "interval") != nil ||
		envelope.DecodeStrict(raw, &claim) != nil || claim.V != 1 || !mobileSecret(claim.Request) ||
		!pairDisplayCode.MatchString(claim.Code) || claim.Expires < 1 || claim.Expires > 90 || claim.Poll != 2 {
		return ErrPolicy
	}
	return nil
}
