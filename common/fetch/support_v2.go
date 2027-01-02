package fetch

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"

	"netode.local/netcore/common/envelope"
)

const (
	SupportV2TicketsPath     = "/api/m/v2/support/tickets"
	SupportV2AttachmentsPath = "/api/m/v2/support/attachments"
	supportV2ThreadLimit     = 512 * 1024
	supportV2UploadLimit     = 3 * 1024 * 1024
	supportV2DownloadLimit   = 2 * 1024 * 1024
)

var (
	supportTicketIDRe     = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	supportAttachmentIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	supportUploadNameRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,80}$`)
)

func ValidSupportTicketID(id string) bool {
	return supportTicketIDRe.MatchString(id)
}

func validSupportTicketID(id string) bool {
	return ValidSupportTicketID(id)
}

func ValidSupportAttachmentID(id string) bool {
	return supportAttachmentIDRe.MatchString(id)
}

func validSupportAttachmentID(id string) bool {
	return ValidSupportAttachmentID(id)
}

func ValidSupportUploadName(name string) bool {
	return supportUploadNameRe.MatchString(name) && !strings.Contains(name, "..")
}

func validSupportAttachmentIDs(ids []string) bool {
	if len(ids) > 3 {
		return false
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !validSupportAttachmentID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func ValidSupportV2Create(subject, message string, attachmentIDs []string, key string) bool {
	if !diagnosticKey.MatchString(key) || !validSupportAttachmentIDs(attachmentIDs) {
		return false
	}
	if strings.TrimSpace(subject) == "" || !supportText(subject, 200, false) {
		return false
	}
	if !supportText(message, 3000, true) {
		return false
	}
	return strings.TrimSpace(message) != "" || len(attachmentIDs) > 0
}

func ValidSupportV2Reply(ticketID, message string, attachmentIDs []string, key string) bool {
	if !validSupportTicketID(ticketID) || !diagnosticKey.MatchString(key) || !validSupportAttachmentIDs(attachmentIDs) {
		return false
	}
	if !supportText(message, 3000, true) {
		return false
	}
	return strings.TrimSpace(message) != "" || len(attachmentIDs) > 0
}

func ValidSupportMediaContentType(ct string) bool {
	switch ct {
	case "image/jpeg", "image/png", "image/webp":
		return true
	default:
		return false
	}
}

func detectSupportMediaMagic(raw []byte) string {
	if len(raw) < 12 {
		return ""
	}
	if raw[0] == 0xff && raw[1] == 0xd8 && raw[2] == 0xff {
		return "image/jpeg"
	}
	if bytes.HasPrefix(raw, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return "image/png"
	}
	if bytes.HasPrefix(raw, []byte("RIFF")) && bytes.Equal(raw[8:12], []byte("WEBP")) {
		return "image/webp"
	}
	return ""
}

func readSupportUploadFile(path, contentType string) ([]byte, error) {
	if !ValidSupportMediaContentType(contentType) || path == "" || len(path) > 512 {
		return nil, ErrPolicy
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 12 || info.Size() > supportV2UploadLimit {
		return nil, ErrPolicy
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) < 12 || len(raw) > supportV2UploadLimit {
		clear(raw)
		return nil, ErrPolicy
	}
	if detectSupportMediaMagic(raw) == "" {
		clear(raw)
		return nil, ErrPolicy
	}
	return raw, nil
}

func ValidateSupportV2AttachmentBinary(raw []byte) error {
	if len(raw) < 12 || len(raw) > supportV2DownloadLimit {
		return ErrPolicy
	}
	if detectSupportMediaMagic(raw) == "" {
		return ErrPolicy
	}
	return nil
}

func ValidateSupportV2Tickets(raw []byte, owner, thumb string) error {
	var response struct {
		Version int               `json:"v"`
		Owner   string            `json:"account_scope"`
		Device  string            `json:"device_key_thumbprint"`
		Tickets []json.RawMessage `json:"tickets"`
	}
	if len(raw) > supportV2ThreadLimit ||
		envelope.ExactMembers(raw, "v", "account_scope", "device_key_thumbprint", "tickets") != nil ||
		envelope.DecodeStrict(raw, &response) != nil ||
		response.Version != 2 || response.Owner != owner || response.Device != thumb ||
		len(response.Tickets) > 20 {
		return ErrPolicy
	}
	ids := make(map[string]bool, len(response.Tickets))
	for _, rawTicket := range response.Tickets {
		var t struct {
			ID                 string `json:"id"`
			Subject            string `json:"subject"`
			Status             string `json:"status"`
			Delivery           string `json:"delivery"`
			MessageCount       int    `json:"message_count"`
			LastSender         string `json:"last_sender"`
			LastPreview        string `json:"last_preview"`
			LastMessageID      string `json:"last_message_id"`
			LastAdminMessageID string `json:"last_admin_message_id"`
			LastAt             int64  `json:"last_at"`
			CreatedAt          int64  `json:"created_at"`
			AttachmentCount    int    `json:"attachment_count"`
		}
		if envelope.ExactMembers(
			rawTicket,
			"id", "subject", "status", "delivery", "message_count",
			"last_sender", "last_preview", "last_message_id", "last_admin_message_id",
			"last_at", "created_at", "attachment_count",
		) != nil || envelope.DecodeStrict(rawTicket, &t) != nil {
			return ErrPolicy
		}
		if !validSupportTicketID(t.ID) || ids[t.ID] ||
			!supportText(t.Subject, 200, true) ||
			!supportText(t.LastPreview, 240, true) ||
			(t.Status != "open" && t.Status != "closed") ||
			(t.LastSender != "user" && t.LastSender != "admin" && t.LastSender != "system") ||
			t.MessageCount < 0 || t.MessageCount > 100000 ||
			t.AttachmentCount < 0 || t.AttachmentCount > 1000 ||
			t.CreatedAt < 0 || t.LastAt < 0 {
			return ErrPolicy
		}
		if !validNonNegativeID(t.LastMessageID) || !validNonNegativeID(t.LastAdminMessageID) {
			return ErrPolicy
		}
		switch t.Delivery {
		case "queued", "sending", "sent", "uncertain":
		default:
			return ErrPolicy
		}
		ids[t.ID] = true
	}
	return nil
}

func validNonNegativeID(s string) bool {
	if s == "0" {
		return true
	}
	return validSupportTicketID(s)
}

func ValidateSupportV2Thread(raw []byte, owner, thumb string) error {
	var response struct {
		Version  int               `json:"v"`
		Owner    string            `json:"account_scope"`
		Device   string            `json:"device_key_thumbprint"`
		Ticket   json.RawMessage   `json:"ticket"`
		Messages []json.RawMessage `json:"messages"`
	}
	if len(raw) > supportV2ThreadLimit ||
		envelope.ExactMembers(raw, "v", "account_scope", "device_key_thumbprint", "ticket", "messages") != nil ||
		envelope.DecodeStrict(raw, &response) != nil ||
		response.Version != 2 || response.Owner != owner || response.Device != thumb ||
		len(response.Messages) > 50 {
		return ErrPolicy
	}
	var ticket struct {
		ID        string `json:"id"`
		Subject   string `json:"subject"`
		Status    string `json:"status"`
		Delivery  string `json:"delivery"`
		CreatedAt int64  `json:"created_at"`
		LastAt    int64  `json:"last_at"`
	}
	if envelope.ExactMembers(response.Ticket, "id", "subject", "status", "delivery", "created_at", "last_at") != nil ||
		envelope.DecodeStrict(response.Ticket, &ticket) != nil ||
		!validSupportTicketID(ticket.ID) ||
		!supportText(ticket.Subject, 200, true) ||
		(ticket.Status != "open" && ticket.Status != "closed") ||
		ticket.CreatedAt < 0 || ticket.LastAt < 0 {
		return ErrPolicy
	}
	switch ticket.Delivery {
	case "queued", "sending", "sent", "uncertain":
	default:
		return ErrPolicy
	}
	msgIDs := make(map[string]bool, len(response.Messages))
	for _, rawMsg := range response.Messages {
		var msg struct {
			ID          string            `json:"id"`
			Sender      string            `json:"sender"`
			Body        string            `json:"body"`
			Delivery    string            `json:"delivery"`
			CreatedAt   int64             `json:"created_at"`
			Attachments []json.RawMessage `json:"attachments"`
		}
		if envelope.ExactMembers(rawMsg, "id", "sender", "body", "delivery", "created_at", "attachments") != nil ||
			envelope.DecodeStrict(rawMsg, &msg) != nil ||
			!validSupportTicketID(msg.ID) || msgIDs[msg.ID] ||
			(msg.Sender != "user" && msg.Sender != "admin" && msg.Sender != "system") ||
			!supportText(msg.Body, 4000, true) ||
			msg.CreatedAt < 0 || len(msg.Attachments) > 3 {
			return ErrPolicy
		}
		switch msg.Delivery {
		case "queued", "sending", "sent", "uncertain":
		default:
			return ErrPolicy
		}
		for _, rawAtt := range msg.Attachments {
			var att struct {
				ID          string `json:"id"`
				ContentType string `json:"content_type"`
				SizeBytes   int    `json:"size_bytes"`
				Width       int    `json:"width"`
				Height      int    `json:"height"`
				Expired     bool   `json:"expired"`
			}
			if envelope.ExactMembers(rawAtt, "id", "content_type", "size_bytes", "width", "height", "expired") != nil ||
				envelope.DecodeStrict(rawAtt, &att) != nil ||
				!validSupportAttachmentID(att.ID) ||
				!ValidSupportMediaContentType(att.ContentType) ||
				att.SizeBytes < 1 || att.SizeBytes > supportV2DownloadLimit ||
				att.Width < 1 || att.Width > 4096 ||
				att.Height < 1 || att.Height > 4096 {
				return ErrPolicy
			}
		}
		msgIDs[msg.ID] = true
	}
	return nil
}

func ValidateSupportV2AttachmentUpload(raw []byte, owner, thumb string) error {
	var response struct {
		Version    int             `json:"v"`
		Owner      string          `json:"account_scope"`
		Device     string          `json:"device_key_thumbprint"`
		Attachment json.RawMessage `json:"attachment"`
	}
	if len(raw) > 8192 ||
		envelope.ExactMembers(raw, "v", "account_scope", "device_key_thumbprint", "attachment") != nil ||
		envelope.DecodeStrict(raw, &response) != nil ||
		response.Version != 2 || response.Owner != owner || response.Device != thumb {
		return ErrPolicy
	}
	var att struct {
		ID          string `json:"id"`
		ContentType string `json:"content_type"`
		SizeBytes   int    `json:"size_bytes"`
		Width       int    `json:"width"`
		Height      int    `json:"height"`
		Sha256      string `json:"sha256"`
	}
	if envelope.ExactMembers(response.Attachment, "id", "content_type", "size_bytes", "width", "height", "sha256") != nil ||
		envelope.DecodeStrict(response.Attachment, &att) != nil ||
		!validSupportAttachmentID(att.ID) ||
		!ValidSupportMediaContentType(att.ContentType) ||
		att.SizeBytes < 1 || att.SizeBytes > supportV2DownloadLimit ||
		att.Width < 1 || att.Width > 4096 ||
		att.Height < 1 || att.Height > 4096 ||
		len(att.Sha256) != 64 {
		return ErrPolicy
	}
	for _, c := range att.Sha256 {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ErrPolicy
		}
	}
	return nil
}

func isSupportV2Operation(op string) bool {
	switch op {
	case "support_v2_list", "support_v2_thread", "support_v2_create",
		"support_v2_reply", "support_v2_upload_attachment", "support_v2_download_attachment":
		return true
	default:
		return false
	}
}

func supportV2TicketPath(ticketID string) string {
	return SupportV2TicketsPath + "/" + ticketID
}

func supportV2MessagesPath(ticketID string) string {
	return SupportV2TicketsPath + "/" + ticketID + "/messages"
}

func supportV2AttachmentPath(attachmentID string) string {
	return SupportV2AttachmentsPath + "/" + attachmentID
}

func parsePositiveTicketID(id string) bool {
	n, err := strconv.ParseInt(id, 10, 32)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == id
}
