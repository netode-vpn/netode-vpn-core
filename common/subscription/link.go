package subscription

import (
	"regexp"
	"strings"

	"netode.local/netcore/common/envelope"
)

var linkPattern = regexp.MustCompile(`^https://usauth\.netode\.xyz/sub/([A-Za-z0-9_.~-]{1,128})/[A-Za-z0-9_-]{1,256}$`)

func ValidateLink(raw []byte, account, thumb, selected string) error {
	var response struct {
		Version      int    `json:"v"`
		Account      string `json:"account_scope"`
		Thumb        string `json:"device_key_thumbprint"`
		Subscription string `json:"subscription_id"`
		Limit        int    `json:"devices_limit"`
		Link         string `json:"link"`
	}
	if len(raw) > 2048 || envelope.ExactMembers(raw, "v", "account_scope", "device_key_thumbprint", "subscription_id", "devices_limit", "link") != nil ||
		envelope.DecodeStrict(raw, &response) != nil || response.Version != 1 || account == "" || thumb == "" || !decimal(selected) ||
		response.Account != account || response.Thumb != thumb || response.Subscription != selected || response.Limit < 1 ||
		!linkPattern.MatchString(response.Link) || strings.Contains(response.Link, "/./") || strings.Contains(response.Link, "/../") {
		return ErrSnapshot
	}
	return nil
}
