// Package routing validates device-local destination rules.
package routing

import (
	"errors"
	"net/netip"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

type Kind string

const (
	Domain Kind = "domain"
	Suffix Kind = "suffix"
	IP     Kind = "ip"
)

type Action string

const (
	VPN    Action = "vpn"
	Direct Action = "direct"
)

type DestinationRule struct {
	Kind   Kind   `json:"kind"`
	Value  string `json:"value"`
	Action Action `json:"action"`
}

type ConflictKind string

const (
	Duplicate      ConflictKind = "duplicate"
	OppositeAction ConflictKind = "opposite_action"
)

type Conflict struct {
	Index int          `json:"index"`
	Kind  ConflictKind `json:"kind"`
}

type Preview struct {
	Rule          DestinationRule `json:"rule"`
	Conflicts     []Conflict      `json:"conflicts"`
	StrictBlocked bool            `json:"strict_blocked"`
}

var ErrInvalidDestinationRule = errors.New("invalid destination rule")

// PreviewDestination normalizes the candidate and compares its match scope with
// existing rules. The report never changes or reorders existing rules.
func PreviewDestination(candidate DestinationRule, existing []DestinationRule, strict bool) (Preview, error) {
	rule, err := normalize(candidate)
	if err != nil {
		return Preview{}, err
	}
	preview := Preview{
		Rule:          rule,
		Conflicts:     []Conflict{},
		StrictBlocked: strict && rule.Action == Direct,
	}
	for index, item := range existing {
		other, err := normalize(item)
		if err != nil {
			return Preview{}, err
		}
		switch {
		case rule == other:
			preview.Conflicts = append(preview.Conflicts, Conflict{index, Duplicate})
		case rule.Action != other.Action && overlaps(rule, other):
			preview.Conflicts = append(preview.Conflicts, Conflict{index, OppositeAction})
		}
	}
	return preview, nil
}

func normalize(rule DestinationRule) (DestinationRule, error) {
	if rule.Action != VPN && rule.Action != Direct || len(rule.Value) > 1024 || !utf8.ValidString(rule.Value) {
		return DestinationRule{}, ErrInvalidDestinationRule
	}
	value := strings.TrimSpace(rule.Value)
	switch rule.Kind {
	case Domain, Suffix:
		domain, err := idna.Lookup.ToASCII(value)
		if err != nil {
			return DestinationRule{}, ErrInvalidDestinationRule
		}
		domain = strings.TrimSuffix(strings.ToLower(domain), ".")
		labels := strings.Split(domain, ".")
		if len(domain) > 253 || len(labels) < 2 || !validDomainLabels(labels) {
			return DestinationRule{}, ErrInvalidDestinationRule
		}
		rule.Value = domain
	case IP:
		prefix, ok := canonicalPrefix(value)
		if !ok {
			return DestinationRule{}, ErrInvalidDestinationRule
		}
		rule.Value = prefix.String()
		if prefix.Bits() == prefix.Addr().BitLen() {
			rule.Value = prefix.Addr().String()
		}
	default:
		return DestinationRule{}, ErrInvalidDestinationRule
	}
	return rule, nil
}

func validDomainLabels(labels []string) bool {
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	// Reject numeric endings, including the hexadecimal notation accepted by
	// some URL parsers for legacy IPv4 addresses.
	last := labels[len(labels)-1]
	if strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "" {
		return false
	}
	return strings.Trim(last, "0123456789") != ""
}

func canonicalPrefix(value string) (netip.Prefix, bool) {
	if addr, err := netip.ParseAddr(value); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, false
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, false
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), true
}

func overlaps(a, b DestinationRule) bool {
	if a.Kind == IP && b.Kind == IP {
		first, _ := canonicalPrefix(a.Value)
		second, _ := canonicalPrefix(b.Value)
		return first.Overlaps(second)
	}
	if a.Kind == IP || b.Kind == IP {
		return false
	}
	return a.Value == b.Value ||
		a.Kind == Suffix && strings.HasSuffix(b.Value, "."+a.Value) ||
		b.Kind == Suffix && strings.HasSuffix(a.Value, "."+b.Value)
}
