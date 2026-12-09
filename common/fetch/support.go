package fetch

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"netode.local/netcore/common/envelope"
)

const SupportPath = "/api/m/v1/support/tickets"
const AnonymousSupportPath = "/api/m/v1/support/anonymous-tickets"
const supportLimit = 192 * 1024

var anonymousSupportEmail = regexp.MustCompile(`^[A-Za-z0-9_+%'-]+(?:\.[A-Za-z0-9_+%'-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$`)

func validAnonymousSupport(raw []byte, key string) bool {
	var ticket struct {
		Email    string `json:"email"`
		Category string `json:"category"`
		Message  string `json:"message"`
	}
	return envelope.ExactMembers(raw, "email", "category", "message") == nil &&
		envelope.DecodeStrict(raw, &ticket) == nil && len(ticket.Email) <= 254 &&
		strings.IndexByte(ticket.Email, '@') <= 64 && anonymousSupportEmail.MatchString(ticket.Email) &&
		(ticket.Category == "service" || ticket.Category == "app") && ValidSupportInput(ticket.Category, ticket.Message, key)
}

func ValidSupportInput(subject, message, key string) bool {
	return diagnosticKey.MatchString(key) && strings.TrimSpace(subject) != "" && strings.TrimSpace(message) != "" &&
		supportText(subject, 200, false) && supportText(message, 3000, true)
}

func supportText(value string, limit int, multiline bool) bool {
	if len(value) > limit || !utf8.ValidString(value) {
		return false
	}
	for _, c := range value {
		if (c < 32 || c >= 127 && c <= 159) && !(multiline && (c == '\n' || c == '\t')) {
			return false
		}
	}
	return true
}

func ValidateSupportTickets(raw []byte, owner, thumb string) error {
	var response struct {
		Version int               `json:"v"`
		Owner   string            `json:"account_scope"`
		Device  string            `json:"device_key_thumbprint"`
		Tickets []json.RawMessage `json:"tickets"`
	}
	if len(raw) > supportLimit || envelope.ExactMembers(raw, "v", "account_scope", "device_key_thumbprint", "tickets") != nil ||
		envelope.DecodeStrict(raw, &response) != nil || response.Version != 1 || response.Owner != owner ||
		response.Device != thumb || len(response.Tickets) > 12 {
		return ErrPolicy
	}
	ids := make(map[string]bool)
	for _, rawTicket := range response.Tickets {
		var ticket struct {
			ID       string `json:"id"`
			Subject  string `json:"subject"`
			Message  string `json:"message"`
			Reply    string `json:"reply"`
			Delivery string `json:"delivery"`
		}
		if envelope.ExactMembers(rawTicket, "id", "subject", "message", "reply", "delivery") != nil ||
			envelope.DecodeStrict(rawTicket, &ticket) != nil {
			return ErrPolicy
		}
		id, err := strconv.ParseInt(ticket.ID, 10, 32)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != ticket.ID || ids[ticket.ID] ||
			!supportText(ticket.Subject, 200, true) || !supportText(ticket.Message, 3000, true) ||
			!supportText(ticket.Reply, 4000, true) {
			return ErrPolicy
		}
		switch ticket.Delivery {
		case "queued", "sending", "sent", "uncertain":
		default:
			return ErrPolicy
		}
		ids[ticket.ID] = true
	}
	return nil
}
