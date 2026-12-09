package cache

import (
	"encoding/json"

	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/common/update"
)

func SelectUpdate(raw []byte, pin trust.Root, sample Sample, target update.Target) (*update.Artifact, error) {
	s, roots, err := read(raw, pin)
	if err != nil {
		return nil, err
	}
	at, err := now(s.Clock, sample)
	if err != nil {
		return nil, err
	}
	return updateCandidate(s, roots, pin.Version+uint64(len(s.Roots)), at, target)
}

func currentUpdateDelegation(s State, roots map[uint64]trust.Root, rootVersion uint64, at int64) (trust.Delegation, error) {
	if s.Delegation == nil {
		return trust.Delegation{}, trust.ErrTrust
	}
	d, _, err := trustAt(*s.Delegation, roots, at)
	if err != nil || d.RootVersion != rootVersion {
		return trust.Delegation{}, trust.ErrTrust
	}
	return d, nil
}

func installUpdateManifest(s *State, roots map[uint64]trust.Root, rootVersion uint64, at int64, raw json.RawMessage) (bool, error) {
	d, err := currentUpdateDelegation(*s, roots, rootVersion, at)
	if err != nil {
		return false, err
	}
	candidate, err := verifyObject(raw, d, envelope.Scope{}, at, envelope.Update)
	if err != nil {
		return false, err
	}
	if _, err := update.DecodeManifest(candidate.Data()); err != nil {
		return false, err
	}
	changed, err := compareUpdateObject(s.UpdateManifest, roots, at, envelope.Update, candidate)
	if err != nil || !changed {
		return false, err
	}
	s.UpdateManifest = &SavedProfile{Accepted{raw, at}, *s.Delegation, at}
	return true, nil
}

func compareUpdateObject(previous *SavedProfile, roots map[uint64]trust.Root, at int64, kind string, candidate envelope.Object) (bool, error) {
	var checkpoint envelope.Checkpoint
	if previous != nil {
		d, _, err := trustAt(previous.Trust, roots, previous.At)
		if err != nil || previous.At <= 0 || previous.At > at {
			return false, ErrState
		}
		old, err := verifyObject(previous.Raw, d, envelope.Scope{}, previous.At, kind)
		if err != nil {
			return false, ErrState
		}
		checkpoint = old.Checkpoint()
	}
	return candidate.Compare(checkpoint)
}

// updateCandidate revalidates with the latest root and delegation when selecting
// a release. A historical checkpoint can block rollback without authorizing a download.
func updateCandidate(s State, roots map[uint64]trust.Root, rootVersion uint64, at int64, target update.Target) (*update.Artifact, error) {
	if s.UpdateManifest == nil {
		return nil, nil
	}
	d, err := currentUpdateDelegation(s, roots, rootVersion, at)
	if err != nil {
		return nil, err
	}
	candidate, err := verifyObject(s.UpdateManifest.Raw, d, envelope.Scope{}, at, envelope.Update)
	if err != nil {
		return nil, err
	}
	manifest, err := update.DecodeManifest(candidate.Data())
	if err != nil {
		return nil, err
	}
	artifact, found := manifest.Select(target)
	if !found {
		return nil, nil
	}
	return &artifact, nil
}
