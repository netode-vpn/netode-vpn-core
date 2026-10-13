package envelope

import "crypto/sha256"

// Checkpoint is stored separately for each kind and session scope, alongside
// the accepted profile bytes. A zero checkpoint means no previous object.
type Checkpoint struct {
	Kind     string
	Scope    Scope
	Epoch    uint64
	Sequence uint64
	Digest   [sha256.Size]byte
}

// Compare reports whether the candidate advances the checkpoint. An identical
// repeat returns false and must not refresh the cache's freshness timestamp.
// This is a pure comparison: the caller must compare and save atomically,
// re-reading the checkpoint inside the same transaction that saves the data.
func (o Object) Compare(saved Checkpoint) (bool, error) {
	next := o.Checkpoint()
	if !validKind(next.Kind) || next.Epoch == 0 || next.Sequence == 0 {
		return false, ErrFormat
	}
	if saved == (Checkpoint{}) {
		return true, nil
	}
	if saved.Kind != next.Kind || saved.Scope != next.Scope {
		return false, ErrScope
	}
	if saved.Epoch == 0 || saved.Sequence == 0 || saved.Epoch > MaxSequence || saved.Sequence > MaxSequence {
		return false, ErrFormat
	}
	if next.Epoch < saved.Epoch || next.Epoch == saved.Epoch && next.Sequence < saved.Sequence {
		return false, ErrRollback
	}
	if next.Epoch == saved.Epoch && next.Sequence == saved.Sequence {
		if next.Digest != saved.Digest {
			return false, ErrRollback
		}
		return false, nil
	}
	return true, nil
}
