package account

import (
	"encoding/json"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
)

type TrialLimits struct {
	Days      int `json:"days"`
	Devices   int `json:"devices"`
	TrafficGB int `json:"traffic_gb"`
}

func DecodeTrialLimits(raw []byte) (TrialLimits, error) {
	var limits TrialLimits
	if envelope.ExactMembers(raw, "days", "devices", "traffic_gb") != nil ||
		envelope.DecodeStrict(raw, &limits) != nil ||
		limits.Days < 1 || limits.Days > 365 || limits.Devices < 1 || limits.Devices > 100 ||
		limits.TrafficGB < 0 || limits.TrafficGB > 10000 {
		return TrialLimits{}, ErrResponse
	}
	return limits, nil
}

func ValidateTrialOffer(raw []byte, expectedAccount, expectedThumb string) error {
	var reply struct {
		V       int             `json:"v"`
		Account string          `json:"account_scope"`
		Thumb   string          `json:"device_key_thumbprint"`
		State   string          `json:"state"`
		Offer   json.RawMessage `json:"offer"`
	}
	var fields map[string]json.RawMessage
	if len(raw) > 4096 || envelope.DecodeStrict(raw, &reply) != nil ||
		json.Unmarshal(raw, &fields) != nil || len(fields) != 5 ||
		fields["v"] == nil || fields["account_scope"] == nil || fields["device_key_thumbprint"] == nil ||
		fields["state"] == nil || fields["offer"] == nil || reply.V != 1 ||
		!binding(reply.Account, reply.Thumb, expectedAccount, expectedThumb) {
		return ErrResponse
	}
	switch reply.State {
	case "available":
		_, err := DecodeTrialLimits(reply.Offer)
		return err
	case "used", "verification_required":
		if string(reply.Offer) == "null" {
			return nil
		}
	}
	return ErrResponse
}

func ValidateTrialReceipt(raw []byte, expectedAccount, expectedThumb string) error {
	var reply struct {
		V       int    `json:"v"`
		Account string `json:"account_scope"`
		Thumb   string `json:"device_key_thumbprint"`
		ID      string `json:"subscription_id"`
	}
	if len(raw) > 4096 || !exact(raw, "v", "account_scope", "device_key_thumbprint", "subscription_id") ||
		envelope.DecodeStrict(raw, &reply) != nil || reply.V != 1 ||
		!binding(reply.Account, reply.Thumb, expectedAccount, expectedThumb) {
		return ErrResponse
	}
	if _, ok := profile.SubscriptionVariant(reply.ID); !ok {
		return ErrResponse
	}
	return nil
}
