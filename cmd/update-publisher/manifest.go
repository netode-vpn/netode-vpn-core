package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"netode.local/netcore/common/cache"
	"netode.local/netcore/common/envelope"
	"netode.local/netcore/common/trust"
	"netode.local/netcore/common/update"
)

const signedType = "application/vnd.netode.update.v1+json"

type signedWire struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		KeyID     string `json:"keyid"`
		Signature string `json:"sig"`
	} `json:"signatures"`
}

func readWire(raw []byte) (signedWire, error) {
	var wire signedWire
	if len(raw) > envelope.MaxEnvelopeBytes || envelope.DecodeStrict(raw, &wire) != nil ||
		wire.PayloadType != signedType || len(wire.Signatures) != 1 {
		return wire, update.ErrManifest
	}
	return wire, nil
}

func verifyManifest(root trust.Root, bundle cache.MetadataBundle, raw []byte, now time.Time) (envelope.Object, update.Manifest, error) {
	for _, rotation := range bundle.Roots {
		next, err := trust.Rotate(rotation, root, now)
		if err != nil {
			return envelope.Object{}, update.Manifest{}, err
		}
		root = next
	}
	delegation, _, err := trust.Verify(bundle.Delegation, root, now)
	if err != nil {
		return envelope.Object{}, update.Manifest{}, err
	}
	wire, err := readWire(raw)
	if err != nil {
		return envelope.Object{}, update.Manifest{}, err
	}
	authority, err := delegation.Authority(wire.Signatures[0].KeyID, envelope.Update)
	if err != nil {
		return envelope.Object{}, update.Manifest{}, err
	}
	object, err := envelope.Verify(raw, authority, envelope.Scope{}, now)
	if err != nil {
		return envelope.Object{}, update.Manifest{}, err
	}
	manifest, err := update.DecodeManifest(object.Data())
	return object, manifest, err
}

// The previous public file provides only a rollback floor, even after its
// signer expires or is retired. It cannot authorize an APK or a new signer.
func publishedCheckpoint(raw []byte) (envelope.Checkpoint, error) {
	wire, err := readWire(raw)
	if err != nil {
		return envelope.Checkpoint{}, err
	}
	payload, err := envelope.DecodeBase64(wire.Payload)
	if err != nil || len(payload) > envelope.MaxPayloadBytes {
		return envelope.Checkpoint{}, update.ErrManifest
	}
	var prior struct {
		Version   int             `json:"v"`
		Kind      string          `json:"type"`
		KeyID     string          `json:"kid"`
		Algorithm string          `json:"alg"`
		Epoch     uint64          `json:"epoch"`
		Sequence  uint64          `json:"seq"`
		IssuedAt  int64           `json:"issued_at"`
		ExpiresAt int64           `json:"expires_at"`
		Scope     envelope.Scope  `json:"scope"`
		Data      json.RawMessage `json:"data"`
	}
	if envelope.DecodeStrict(payload, &prior) != nil || prior.Version != 1 || prior.Kind != envelope.Update ||
		prior.Scope != (envelope.Scope{}) || prior.Epoch == 0 || prior.Epoch > envelope.MaxSequence ||
		prior.Sequence == 0 || prior.Sequence > envelope.MaxSequence {
		return envelope.Checkpoint{}, errors.New("invalid previous publication")
	}
	return envelope.Checkpoint{Kind: envelope.Update, Epoch: prior.Epoch, Sequence: prior.Sequence,
		Digest: sha256.Sum256(envelope.PAE(wire.PayloadType, payload))}, nil
}
