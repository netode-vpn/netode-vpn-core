package fetch

import (
	"encoding/json"
	"regexp"
	"strings"

	"netode.local/netcore/common/envelope"
)

var telegramBotPath = regexp.MustCompile(`^https://t[.]me/[A-Za-z][A-Za-z0-9_]{2,28}[Bb][Oo][Tt]$`)
var telegramDisplayCode = regexp.MustCompile(`^[0-9]{6}$`)

func ValidateTelegramStart(raw []byte) error {
	var start struct {
		V       int    `json:"v"`
		Request string `json:"request_id"`
		Link    string `json:"bot_url"`
		Code    string `json:"display_code"`
		Expires int    `json:"expires_in"`
		Poll    int    `json:"interval"`
	}
	if envelope.DecodeStrict(raw, &start) != nil ||
		envelope.ExactMembers(raw, "v", "request_id", "bot_url", "display_code", "expires_in", "interval") != nil ||
		start.V != 1 || !mobileSecret(start.Request) || !telegramDisplayCode.MatchString(start.Code) ||
		start.Expires < 1 || start.Expires > 300 || start.Poll != 3 {
		return ErrPolicy
	}
	bot, tail, ok := strings.Cut(start.Link, "?start=appauth_")
	if !ok || !telegramBotPath.MatchString(bot) || tail != start.Request {
		return ErrPolicy
	}
	return nil
}

func ValidateApprovalPoll(raw []byte, thumb string, now int64, maxInterval int) error {
	var poll struct {
		V        int             `json:"v"`
		Status   string          `json:"status"`
		Interval int             `json:"interval"`
		Session  json.RawMessage `json:"session"`
	}
	if envelope.DecodeStrict(raw, &poll) != nil || poll.V != 1 {
		return ErrPolicy
	}
	switch poll.Status {
	case "pending":
		if poll.Interval < 1 || poll.Interval > maxInterval {
			return ErrPolicy
		}
		return envelope.ExactMembers(raw, "v", "status", "interval")
	case "expired", "denied":
		return envelope.ExactMembers(raw, "v", "status")
	case "approved":
		if envelope.ExactMembers(raw, "v", "status", "session") != nil {
			return ErrPolicy
		}
		_, err := ParseProductionTokens(poll.Session, thumb, now)
		return err
	default:
		return ErrPolicy
	}
}

func ValidateTelegramLinkPoll(raw []byte) error {
	return validateTelegramLinkStatus(raw, false)
}

func ValidateTelegramCodeLink(raw []byte) error {
	return validateTelegramLinkStatus(raw, true)
}

func validateTelegramLinkStatus(raw []byte, byCode bool) error {
	var poll struct {
		V        int    `json:"v"`
		Status   string `json:"status"`
		Interval int    `json:"interval"`
	}
	if envelope.DecodeStrict(raw, &poll) != nil || poll.V != 1 {
		return ErrPolicy
	}
	switch poll.Status {
	case "pending":
		if poll.Interval < 1 || poll.Interval > 3 {
			return ErrPolicy
		}
		return envelope.ExactMembers(raw, "v", "status", "interval")
	case "expired", "linked":
		return envelope.ExactMembers(raw, "v", "status")
	case "denied":
		if !byCode {
			return envelope.ExactMembers(raw, "v", "status")
		}
	case "invalid_code", "conflict":
		if byCode {
			return envelope.ExactMembers(raw, "v", "status")
		}
	}
	return ErrPolicy
}
