package envelope

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// Opt-in vectors come from the isolated PostgreSQL/publisher recovery rehearsal.
// The fixture authority is external test input, never product root metadata.
func TestRestoredPublisherPreservesExistingDeviceCheckpoint(t *testing.T) {
	path := os.Getenv("NETODE_DR_REHEARSAL_VECTORS")
	if path == "" {
		t.Skip("isolated recovery rehearsal vectors not supplied")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 64*1024 {
		t.Fatal("cannot read bounded rehearsal vectors")
	}
	var fixture struct {
		Version int   `json:"v"`
		Now     int64 `json:"now"`
		Policy  struct {
			KeyID       string `json:"kid"`
			Epoch       uint64 `json:"epoch"`
			MaxSequence uint64 `json:"max_seq"`
			NotBefore   int64  `json:"not_before"`
			NotAfter    int64  `json:"not_after"`
			PublicKey   string `json:"public_key"`
		} `json:"policy"`
		Scope    Scope    `json:"scope"`
		Profiles []string `json:"profiles"`
	}
	if json.Unmarshal(raw, &fixture) != nil || fixture.Version != 1 || fixture.Policy.KeyID != "rehearsal-profile" || len(fixture.Profiles) != 3 {
		t.Fatal("only synthetic recovery vectors accepted")
	}
	public, err := base64.RawURLEncoding.DecodeString(fixture.Policy.PublicKey)
	if err != nil || len(public) != ed25519.PublicKeySize {
		t.Fatal("invalid fixture public key")
	}
	authority := Authority{KeyID: fixture.Policy.KeyID, Kind: "profile", Epoch: fixture.Policy.Epoch,
		MaxSequence: fixture.Policy.MaxSequence, PublicKey: public,
		NotBefore: time.Unix(fixture.Policy.NotBefore, 0), NotAfter: time.Unix(fixture.Policy.NotAfter, 0)}
	objects := make([]Object, 3)
	for i, encoded := range fixture.Profiles {
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal("invalid fixture envelope encoding")
		}
		objects[i], err = Verify(data, authority, fixture.Scope, time.Unix(fixture.Now, 0))
		if err != nil {
			t.Fatalf("publisher profile %d verification failed: %v", i, err)
		}
	}
	if objects[0].Checkpoint().Sequence != 1 || objects[1].Checkpoint().Sequence != 3 || objects[2].Checkpoint().Sequence != 4 {
		t.Fatal("rehearsal did not exercise a lost high water mark")
	}
	if changed, err := objects[1].Compare(objects[0].Checkpoint()); !changed || err != nil {
		t.Fatal("pre-failure profile must advance the saved checkpoint")
	}
	if _, err := objects[0].Compare(objects[1].Checkpoint()); !errors.Is(err, ErrRollback) {
		t.Fatal("snapshot profile accepted over the existing checkpoint")
	}
	if changed, err := objects[2].Compare(objects[1].Checkpoint()); !changed || err != nil {
		t.Fatal("restored publisher must advance without clearing the checkpoint")
	}
	if _, err := objects[1].Compare(objects[2].Checkpoint()); !errors.Is(err, ErrRollback) {
		t.Fatal("old source profile accepted after restored publication")
	}
	if changed, err := objects[2].Compare(objects[2].Checkpoint()); changed || err != nil {
		t.Fatal("identical replay must not refresh the accepted profile")
	}
}
