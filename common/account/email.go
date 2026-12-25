// Package account validates display-only email state; it never grants VPN access.
package account

import (
	"bytes"
	"encoding/json"
	"errors"
	"netode.local/netcore/common/envelope"
	"strings"
	"unicode/utf8"
)

var ErrResponse = errors.New("account response rejected")

type Snapshot struct {
	V                       int    `json:"v"`
	Account                 string `json:"account_scope"`
	Thumb                   string `json:"device_key_thumbprint"`
	Observed                int64  `json:"observed_at"`
	Email                   string `json:"email"`
	Verified                bool   `json:"email_verified"`
	Mail                    string `json:"mail_state"`
	Trial                   bool   `json:"trial_offer_available"`
	PasswordChangeAvailable bool   `json:"password_change_available,omitempty"`
	GoogleLinked            bool   `json:"google_linked,omitempty"`
	TelegramLinked          bool   `json:"telegram_linked,omitempty"`
}

type Receipt struct {
	V         int    `json:"v"`
	Account   string `json:"account_scope"`
	Thumb     string `json:"device_key_thumbprint"`
	Operation string `json:"operation_key"`
	Mail      string `json:"mail_state"`
	Verified  bool   `json:"email_verified"`
}

func exact(raw []byte, fields ...string) bool {
	if len(raw) == 0 || len(raw) > 4096 || envelope.ExactMembers(raw, fields...) != nil {
		return false
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil {
		return false
	}
	for _, field := range fields {
		if bytes.Equal(bytes.TrimSpace(members[field]), []byte("null")) {
			return false
		}
	}
	return true
}
func mail(value string) bool {
	switch value {
	case "queued", "calling", "accepted", "uncertain", "failed", "skipped":
		return true
	}
	return false
}
func binding(account, thumb, expectedAccount, expectedThumb string) bool {
	return account != "" && thumb != "" && account == expectedAccount && thumb == expectedThumb
}
func Decode(raw []byte, account, thumb string, now int64) (Snapshot, error) {
	var v Snapshot
	base := []string{"v", "account_scope", "device_key_thumbprint", "observed_at", "email", "email_verified", "mail_state", "trial_offer_available"}
	withPw := append(append([]string(nil), base...), "password_change_available")
	withLinks := append(append([]string(nil), base...), "google_linked", "telegram_linked")
	withPwAndLinks := append(append([]string(nil), withPw...), "google_linked", "telegram_linked")
	if !(exact(raw, base...) || exact(raw, withPw...) || exact(raw, withLinks...) || exact(raw, withPwAndLinks...)) || envelope.DecodeStrict(raw, &v) != nil || v.V != 1 || !binding(v.Account, v.Thumb, account, thumb) || v.Observed < 1 || v.Observed > 253402300799 || v.Observed > now+5 || v.Observed < now-300 || !mail(v.Mail) && v.Mail != "none" || v.Trial && !v.Verified {
		return v, ErrResponse
	}
	parts := strings.Split(v.Email, "@")
	if !utf8.ValidString(v.Email) || len(v.Email) > 255 || v.Email != strings.ToLower(strings.TrimSpace(v.Email)) || len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") || strings.ContainsAny(v.Email, " \r\n\t") {
		return v, ErrResponse
	}
	return v, nil
}

func ValidatePasswordChange(raw []byte, account, thumb, operation string) error {
	var v struct {
		V         int    `json:"v"`
		Status    string `json:"status"`
		Account   string `json:"account_scope"`
		Thumb     string `json:"device_key_thumbprint"`
		Operation string `json:"operation_key"`
	}
	if !exact(raw, "v", "status", "account_scope", "device_key_thumbprint", "operation_key") ||
		envelope.DecodeStrict(raw, &v) != nil || v.V != 1 || v.Status != "changed" ||
		!binding(v.Account, v.Thumb, account, thumb) || operation == "" || v.Operation != operation {
		return ErrResponse
	}
	return nil
}
func DecodeReceipt(raw []byte, account, thumb, operation string) (Receipt, error) {
	var v Receipt
	if !exact(raw, "v", "account_scope", "device_key_thumbprint", "operation_key", "mail_state", "email_verified") || envelope.DecodeStrict(raw, &v) != nil || v.V != 1 || !binding(v.Account, v.Thumb, account, thumb) || operation == "" || v.Operation != operation || !mail(v.Mail) {
		return v, ErrResponse
	}
	return v, nil
}
