package cache

import (
	"bytes"
	"encoding/json"
	"regexp"

	"netode.local/netcore/common/envelope"
)

// Android enforces installation/UID checks. This is the bounded IPC contract;
// installed packages and local routing preferences never enter a signed profile.
type AppRoutingParams struct {
	Mode             string   `json:"mode"`
	Packages         []string `json:"packages"`
	ExpectedRevision int64    `json:"expected_revision"`
	ConfirmDirect    bool     `json:"confirm_direct"`
	ConfirmLockdown  bool     `json:"confirm_lockdown"`
	ApplyNow         bool     `json:"apply_now"`
}

var packageNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)

func validAppRouting(raw json.RawMessage) bool {
	var p AppRoutingParams
	if envelope.ExactMembers(raw, "mode", "packages", "expected_revision", "confirm_direct", "confirm_lockdown", "apply_now") != nil || envelope.DecodeStrict(raw, &p) != nil {
		return false
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil {
		return false
	}
	for _, v := range members {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	if p.Mode != "strict" && p.Mode != "except" && p.Mode != "only" || p.Packages == nil || len(p.Packages) > 256 || p.ExpectedRevision < 0 || p.ExpectedRevision > 9007199254740991 {
		return false
	}
	if p.Mode == "strict" && len(p.Packages) != 0 || p.Mode == "only" && len(p.Packages) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, name := range p.Packages {
		if len(name) > 200 || !packageNamePattern.MatchString(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}
