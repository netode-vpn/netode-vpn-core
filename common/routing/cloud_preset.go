package routing

import (
	"encoding/json"
	"errors"
	"sort"

	"netode.local/netcore/common/envelope"
)

var ErrCloudPreset = errors.New("invalid cloud routing preset")

// PresetRule contains only data used by the local domain matcher. In particular
// it carries neither an engine action nor a URL to a remotely loaded rule-set.
type PresetRule struct {
	Kind  Kind   `json:"kind"`
	Value string `json:"value"`
}

type CloudPreset struct {
	V     int          `json:"v"`
	Rules []PresetRule `json:"rules"`
}

type PresetDiff struct {
	Added   []PresetRule `json:"added"`
	Removed []PresetRule `json:"removed"`
}

func DecodeCloudPreset(raw []byte) (CloudPreset, error) {
	var preset CloudPreset
	if envelope.ExactMembers(raw, "v", "rules") != nil || envelope.DecodeStrict(raw, &preset) != nil ||
		preset.V != 1 || len(preset.Rules) > 1024 {
		return CloudPreset{}, ErrCloudPreset
	}
	var fields struct{ Rules []json.RawMessage }
	if json.Unmarshal(raw, &fields) != nil {
		return CloudPreset{}, ErrCloudPreset
	}
	seen := make(map[PresetRule]bool, len(preset.Rules))
	for i, rule := range preset.Rules {
		canonical, err := normalize(DestinationRule{Kind: rule.Kind, Value: rule.Value, Action: Direct})
		if envelope.ExactMembers(fields.Rules[i], "kind", "value") != nil ||
			(rule.Kind != Domain && rule.Kind != Suffix) || err != nil || canonical.Value != rule.Value || seen[rule] {
			return CloudPreset{}, ErrCloudPreset
		}
		seen[rule] = true
	}
	sortPresetRules(preset.Rules)
	return preset, nil
}

func DiffCloudPresets(before, after CloudPreset) PresetDiff {
	old := make(map[PresetRule]bool, len(before.Rules))
	for _, rule := range before.Rules {
		old[rule] = true
	}
	diff := PresetDiff{Added: []PresetRule{}, Removed: []PresetRule{}}
	for _, rule := range after.Rules {
		if !old[rule] {
			diff.Added = append(diff.Added, rule)
		}
		delete(old, rule)
	}
	for rule := range old {
		diff.Removed = append(diff.Removed, rule)
	}
	sortPresetRules(diff.Added)
	sortPresetRules(diff.Removed)
	return diff
}

func sortPresetRules(rules []PresetRule) {
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Value == rules[j].Value {
			return rules[i].Kind < rules[j].Kind
		}
		return rules[i].Value < rules[j].Value
	})
}
