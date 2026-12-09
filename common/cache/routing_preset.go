package cache

import (
	"encoding/json"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/routing"
	"netode.local/netcore/common/trust"
)

type presetVersion struct {
	Epoch    uint64 `json:"epoch"`
	Sequence uint64 `json:"sequence"`
}

type PresetStatus struct {
	presetVersion
	routing.PresetDiff
	Available bool  `json:"available"`
	Pending   bool  `json:"pending"`
	ExpiresAt int64 `json:"expires_at"`
}

func parsePresetReview(raw json.RawMessage) (presetVersion, error) {
	version, err := parsePresetSelection(raw)
	if version.Epoch == 0 {
		return version, ErrRequest
	}
	return version, err
}

func parsePresetSelection(raw json.RawMessage) (presetVersion, error) {
	var version presetVersion
	if envelope.ExactMembers(raw, "epoch", "sequence") != nil || envelope.DecodeStrict(raw, &version) != nil ||
		(version.Epoch == 0) != (version.Sequence == 0) || version.Epoch > envelope.MaxSequence || version.Sequence > envelope.MaxSequence {
		return version, ErrRequest
	}
	return version, nil
}

func usablePreset(s State, roots map[uint64]trust.Root, rootVersion uint64, now int64, record *SavedProfile) envelope.Object {
	if record == nil {
		return envelope.Object{}
	}
	obj, err := currentPresetObject(s, roots, rootVersion, now, record.Raw)
	if err != nil {
		return envelope.Object{}
	}
	return obj
}

func presetPolicy(s State, roots map[uint64]trust.Root, rootVersion uint64, now int64) map[string]any {
	reviewed := usablePreset(s, roots, rootVersion, now, s.ReviewedPreset).Checkpoint()
	selected, _, _ := historicPreset(s.SelectedPreset, roots)
	return map[string]any{
		"reviewed": presetVersion{reviewed.Epoch, reviewed.Sequence},
		"selected": presetVersion{selected.Epoch, selected.Sequence},
		"usable":   usablePreset(s, roots, rootVersion, now, s.SelectedPreset).Checkpoint().Epoch != 0,
	}
}

// SelectedRoutingPreset returns only the explicitly selected, currently
// authorized signed object. Unavailable optional rules leave the VPN usable.
func SelectedRoutingPreset(raw []byte, pin trust.Root, sample Sample) ([]byte, error) {
	s, roots, err := read(raw, pin)
	if err != nil {
		return nil, err
	}
	n, err := now(s.Clock, sample)
	if err != nil {
		return nil, err
	}
	obj := usablePreset(s, roots, pin.Version+uint64(len(s.Roots)), n, s.SelectedPreset)
	return obj.Data(), nil
}

func historicPreset(record *SavedProfile, roots map[uint64]trust.Root) (envelope.Checkpoint, routing.CloudPreset, error) {
	if record == nil {
		return envelope.Checkpoint{}, routing.CloudPreset{}, nil
	}
	d, _, err := trustAt(record.Trust, roots, record.At)
	if err != nil {
		return envelope.Checkpoint{}, routing.CloudPreset{}, ErrState
	}
	obj, err := verifyObject(record.Raw, d, envelope.Scope{}, record.At, envelope.RoutingPreset)
	if err != nil {
		return envelope.Checkpoint{}, routing.CloudPreset{}, ErrState
	}
	preset, err := routing.DecodeCloudPreset(obj.Data())
	return obj.Checkpoint(), preset, err
}

func currentPresetObject(s State, roots map[uint64]trust.Root, rootVersion uint64, now int64, raw []byte) (envelope.Object, error) {
	if s.Delegation == nil {
		return envelope.Object{}, trust.ErrTrust
	}
	d, _, err := trustAt(*s.Delegation, roots, now)
	if err != nil || d.RootVersion != rootVersion {
		return envelope.Object{}, trust.ErrTrust
	}
	return verifyObject(raw, d, envelope.Scope{}, now, envelope.RoutingPreset)
}

func installRoutingPreset(s *State, roots map[uint64]trust.Root, rootVersion uint64, now int64, raw json.RawMessage) (bool, error) {
	obj, err := currentPresetObject(*s, roots, rootVersion, now, raw)
	if err != nil {
		return false, err
	}
	if _, err := routing.DecodeCloudPreset(obj.Data()); err != nil {
		return false, err
	}
	previous, _, err := historicPreset(s.RoutingPreset, roots)
	if err != nil {
		return false, err
	}
	changed, err := obj.Compare(previous)
	if err != nil || !changed {
		return false, err
	}
	s.RoutingPreset = &SavedProfile{Accepted{raw, now}, *s.Delegation, now}
	return true, nil
}

func routingPresetStatus(s State, roots map[uint64]trust.Root, rootVersion uint64, now int64) (PresetStatus, error) {
	status := PresetStatus{PresetDiff: routing.DiffCloudPresets(routing.CloudPreset{}, routing.CloudPreset{})}
	if s.RoutingPreset == nil {
		return status, nil
	}
	current, err := currentPresetObject(s, roots, rootVersion, now, s.RoutingPreset.Raw)
	if err != nil {
		return status, err
	}
	candidate, err := routing.DecodeCloudPreset(current.Data())
	if err != nil {
		return status, ErrState
	}
	seen, previous, err := historicPreset(s.ReviewedPreset, roots)
	if err != nil {
		return status, err
	}
	checkpoint := current.Checkpoint()
	pending, err := current.Compare(seen)
	if err != nil {
		return status, ErrState
	}
	status.presetVersion = presetVersion{checkpoint.Epoch, checkpoint.Sequence}
	status.Available = true
	status.ExpiresAt = current.ExpiresAt().Unix()
	status.PresetDiff = routing.DiffCloudPresets(previous, candidate)
	status.Pending = pending
	return status, nil
}
