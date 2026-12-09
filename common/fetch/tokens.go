package fetch

import (
	"encoding/base64"
	"encoding/json"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/profile"
	"strings"
)

// Tokens are accepted ONLY as a response from verified, root-authorized TLS.
// Client-side JWT syntax/scope checks are not issuer-signature authorization.
type Tokens struct {
	Access         string `json:"access"`
	Refresh        string `json:"refresh"`
	Account        string `json:"account"`
	Session        string `json:"session"`
	Thumb          string `json:"thumb"`
	Expires        int64  `json:"expires"`
	AccountOnly    bool   `json:"account_only,omitempty"`
	SubscriptionID string `json:"subscription_id,omitempty"`
	Guest          bool   `json:"guest,omitempty"`
}

func ValidateLogout(raw []byte) error {
	var r struct {
		V      int    `json:"v"`
		Status string `json:"status"`
	}
	if envelope.DecodeStrict(raw, &r) != nil || envelope.ExactMembers(raw, "v", "status") != nil || r.V != 1 || r.Status != "logged_out" {
		return ErrPolicy
	}
	return nil
}

func ParseLabTokens(raw []byte, thumb string, now int64) (Tokens, error) {
	return parseTokens(raw, thumb, now, "mobile-lab-session-1", "urn:netode:mobile-api-lab", "netode-mobile-lab-profile")
}

// Explicit staging realm; never auto-detect the issuer from an untrusted JWT.
func ParseStagingTokens(raw []byte, thumb string, now int64) (Tokens, error) {
	return parseTokens(raw, thumb, now, "mobile-staging-session-1", "urn:netode:mobile-api-staging", "netode-mobile-staging-profile")
}

func ParseProductionTokens(raw []byte, thumb string, now int64) (Tokens, error) {
	tokens, err := parseTokens(raw, thumb, now, "mobile-session-v1", "urn:netode:mobile-api", "netode-mobile-profile")
	if err == nil && tokens.Guest {
		return Tokens{}, ErrPolicy
	}
	return tokens, err
}

func ParseGuestTokens(raw []byte, thumb string, now int64) (Tokens, error) {
	tokens, err := parseTokens(raw, thumb, now, "mobile-session-v1", "urn:netode:mobile-api", "netode-mobile-profile")
	if err == nil && !tokens.Guest {
		return Tokens{}, ErrPolicy
	}
	return tokens, err
}

func parseTokens(raw []byte, thumb string, now int64, kid, issuer, audience string) (Tokens, error) {
	var r struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Type    string `json:"token_type"`
		Expires int64  `json:"expires_in"`
	}
	var result Tokens
	if len(raw) > 16384 || envelope.DecodeStrict(raw, &r) != nil || envelope.ExactMembers(raw, "access_token", "refresh_token", "token_type", "expires_in") != nil || r.Type != "DPoP" || r.Expires < 1 || r.Expires > 900 || len(r.Access) > 4096 || len(r.Refresh) != 43 {
		return result, ErrPolicy
	}
	if b, e := base64.RawURLEncoding.Strict().DecodeString(r.Refresh); e != nil || len(b) != 32 {
		return result, ErrPolicy
	}
	parts := strings.Split(r.Access, ".")
	if len(parts) != 3 {
		return result, ErrPolicy
	}
	h, e := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if e != nil {
		return result, ErrPolicy
	}
	p, e := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if e != nil {
		return result, ErrPolicy
	}
	sig, e := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if e != nil || len(sig) != 64 {
		return result, ErrPolicy
	}
	var header struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	var claims struct {
		Iss   string `json:"iss"`
		Aud   string `json:"aud"`
		Sub   string `json:"sub"`
		SID   string `json:"sid"`
		IAT   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
		Scope string `json:"scope"`
		CNF   struct {
			JKT string `json:"jkt"`
		} `json:"cnf"`
	}
	if envelope.DecodeStrict(h, &header) != nil || envelope.ExactMembers(h, "typ", "alg", "kid") != nil || header.Typ != "at+jwt" || header.Alg != "EdDSA" || header.KID != kid || envelope.DecodeStrict(p, &claims) != nil || envelope.ExactMembers(p, "iss", "aud", "sub", "sid", "iat", "exp", "scope", "cnf") != nil {
		return result, ErrPolicy
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(p, &fields)
	accountOnly := issuer == "urn:netode:mobile-api" && claims.Scope == "account:read"
	selected := ""
	guest := issuer == "urn:netode:mobile-api" && strings.HasPrefix(claims.Scope, "profile:guest:")
	if issuer == "urn:netode:mobile-api" && (guest || strings.HasPrefix(claims.Scope, "profile:subscription:")) {
		id := strings.TrimPrefix(strings.TrimPrefix(claims.Scope, "profile:subscription:"), "profile:guest:")
		if _, ok := profile.SubscriptionVariant(id); ok {
			selected = id
		}
	}
	if envelope.ExactMembers(fields["cnf"], "jkt") != nil || claims.Iss != issuer || claims.Aud != audience || claims.Scope != "profile:read" && !accountOnly && selected == "" || !identifier(claims.Sub) || len(claims.SID) != 43 || claims.CNF.JKT != thumb || claims.IAT > now+5 || claims.IAT < now-900 || claims.Exp <= now || claims.Exp > claims.IAT+900 || claims.Exp-claims.IAT != r.Expires {
		return result, ErrPolicy
	}
	if b, e := base64.RawURLEncoding.Strict().DecodeString(claims.SID); e != nil || len(b) != 32 {
		return result, ErrPolicy
	}
	return Tokens{Access: r.Access, Refresh: r.Refresh, Account: claims.Sub, Session: claims.SID, Thumb: thumb, Expires: claims.Exp, AccountOnly: accountOnly, SubscriptionID: selected, Guest: guest}, nil
}
