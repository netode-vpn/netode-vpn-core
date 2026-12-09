// Package fetch contains the engine-independent, read-only API transport policy.
package fetch

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/update"
	"sort"
	"strings"
)

var ErrPolicy = errors.New("FETCH_POLICY_REJECTED")

type Edge struct {
	ID         string   `json:"id"`
	ServerName string   `json:"server_name"`
	Addresses  []string `json:"addresses"`
	Pins       []string `json:"pins"`
}
type Manifest struct {
	V                 int      `json:"v"`
	Edges             []Edge   `json:"edges"`
	SubscriptionHosts []string `json:"subscription_hosts,omitempty"`
}

// Root metadata authorizes identities; online bootstrap only changes delivery IPs.
func IdentityDigest(m Manifest) (string, error) {
	type identity struct {
		Name string   `json:"name"`
		Pins []string `json:"pins"`
	}
	byName := map[string][]string{}
	for _, edge := range m.Edges {
		if edge.Validate() != nil {
			return "", ErrPolicy
		}
		pins := append([]string{}, edge.Pins...)
		sort.Strings(pins)
		if previous, ok := byName[edge.ServerName]; ok && strings.Join(previous, ",") != strings.Join(pins, ",") {
			return "", ErrPolicy
		}
		byName[edge.ServerName] = pins
	}
	if len(byName) < 1 || len(byName) > 8 {
		return "", ErrPolicy
	}
	names := []string{}
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	identities := []identity{}
	for _, name := range names {
		identities = append(identities, identity{name, byName[name]})
	}
	raw, _ := json.Marshal(identities)
	prefix := "netode-api-identities-v1\x00"
	if m.SubscriptionHosts != nil {
		hosts, err := subscriptionHosts(m.SubscriptionHosts)
		if err != nil {
			return "", err
		}
		raw, _ = json.Marshal(struct {
			Edges []identity `json:"edges"`
			Hosts []string   `json:"subscription_hosts"`
		}{identities, hosts})
		prefix = "netode-api-identities-v2\x00"
	}
	sum := sha256.Sum256(append([]byte(prefix), raw...))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// No URL, port, redirect, HTTP method or engine configuration comes from IPC.
func DecodeManifest(object envelope.Object) (Manifest, error) {
	raw := object.Data()
	var m Manifest
	if envelope.DecodeStrict(raw, &m) != nil || m.V != 1 || len(m.Edges) < 1 || len(m.Edges) > 8 {
		return m, ErrPolicy
	}
	members := []string{"v", "edges"}
	if m.SubscriptionHosts != nil {
		members = append(members, "subscription_hosts")
		if _, err := subscriptionHosts(m.SubscriptionHosts); err != nil {
			return m, err
		}
	}
	if envelope.ExactMembers(raw, members...) != nil {
		return m, ErrPolicy
	}
	var fields struct {
		Edges []json.RawMessage `json:"edges"`
	}
	_ = json.Unmarshal(raw, &fields)
	seen := map[string]bool{}
	for i, e := range m.Edges {
		if envelope.ExactMembers(fields.Edges[i], "id", "server_name", "addresses", "pins") != nil || !identifier(e.ID) || seen[e.ID] || e.Validate() != nil {
			return m, ErrPolicy
		}
		seen[e.ID] = true
	}
	return m, nil
}
func identifier(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func PublicIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"} {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}
func subscriptionHosts(hosts []string) ([]string, error) {
	if len(hosts) < 1 || len(hosts) > 16 {
		return nil, ErrPolicy
	}
	sorted := append([]string(nil), hosts...)
	sort.Strings(sorted)
	for i, host := range sorted {
		if !publicDNSName(host) || i > 0 && host == sorted[i-1] {
			return nil, ErrPolicy
		}
	}
	return sorted, nil
}

func publicDNSName(name string) bool {
	if name != strings.ToLower(name) || len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".lan", ".home", ".onion"} {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func (e Edge) Validate() error {
	if !identifier(e.ID) || !publicDNSName(e.ServerName) || len(e.Addresses) < 1 || len(e.Addresses) > 4 || len(e.Pins) < 1 || len(e.Pins) > 4 {
		return ErrPolicy
	}
	seen := map[string]bool{}
	for _, ip := range e.Addresses {
		if !PublicIP(ip) || seen[ip] {
			return ErrPolicy
		}
		seen[ip] = true
	}
	seen = map[string]bool{}
	for _, pin := range e.Pins {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(pin)
		if err != nil || len(raw) != 32 || seen[pin] {
			return ErrPolicy
		}
		seen[pin] = true
	}
	return nil
}

type Params struct {
	Operation    string          `json:"operation"`
	Bearer       string          `json:"bearer"`
	Idempotency  string          `json:"idempotency_key,omitempty"`
	Report       json.RawMessage `json:"report,omitempty"`
	Ticket       json.RawMessage `json:"ticket,omitempty"`
	Telemetry    json.RawMessage `json:"telemetry,omitempty"`
	UpdateTarget json.RawMessage `json:"target,omitempty"`
	UpdateSHA256 string          `json:"sha256,omitempty"`
}

func (p Params) UsesPublicTransport() bool {
	return p.Operation == "api_health" || p.Operation == "registration_caps" || p.Operation == "app_update_manifest" || p.Operation == "app_update_apk" || p.Operation == "app_update_policy" ||
		p.publicWritePath() != ""
}

func (p Params) publicWritePath() string {
	switch p.Operation {
	case "diagnostic_report":
		return DiagnosticReportPath
	case "anonymous_support":
		return AnonymousSupportPath
	case "reachability_telemetry":
		return ReachabilityTelemetryPath
	default:
		return ""
	}
}

func ParseParams(raw []byte) (Params, error) {
	var p Params
	if envelope.DecodeStrict(raw, &p) != nil || len(p.Bearer) > 4096 {
		return p, ErrPolicy
	}
	if p.Operation == "diagnostic_report" {
		if envelope.ExactMembers(raw, "operation", "bearer", "idempotency_key", "report") != nil ||
			p.Bearer != "" || !diagnosticKey.MatchString(p.Idempotency) || !validDiagnosticReport(p.Report) {
			return p, ErrPolicy
		}
		return p, nil
	}
	if p.Operation == "anonymous_support" {
		if envelope.ExactMembers(raw, "operation", "bearer", "idempotency_key", "ticket") != nil ||
			p.Bearer != "" || !validAnonymousSupport(p.Ticket, p.Idempotency) {
			return p, ErrPolicy
		}
		return p, nil
	}
	if p.Operation == "reachability_telemetry" {
		if envelope.ExactMembers(raw, "operation", "bearer", "telemetry") != nil ||
			p.Bearer != "" || !validReachabilityTelemetry(p.Telemetry) {
			return p, ErrPolicy
		}
		return p, nil
	}
	if p.Operation == "app_update_apk" {
		if envelope.ExactMembers(raw, "operation", "bearer", "target", "sha256") != nil ||
			p.Bearer != "" || len(p.UpdateSHA256) != 64 {
			return p, ErrPolicy
		}
		if _, err := update.DecodeTarget(p.UpdateTarget); err != nil {
			return p, ErrPolicy
		}
		return p, nil
	}
	if envelope.ExactMembers(raw, "operation", "bearer") != nil {
		return p, ErrPolicy
	}
	switch p.Operation {
	case "profile":
		if p.Bearer == "" {
			return p, ErrPolicy
		}
	case "health", "api_health", "registration_caps", "app_update_manifest", "app_update_policy", "lab_trace":
		if p.Bearer != "" {
			return p, ErrPolicy
		}
	default:
		return p, ErrPolicy
	}
	for _, c := range p.Bearer {
		if c < 33 || c > 126 {
			return p, ErrPolicy
		}
	}
	return p, nil
}
