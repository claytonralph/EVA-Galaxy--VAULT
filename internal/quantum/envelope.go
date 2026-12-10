//go:build go1.27

// Package quantum contains experimental recipient envelope adapters. It is not
// an archive format, a credential verifier or a release-ready encryption engine.
package quantum

import (
	"crypto/hpke"
	"encoding/binary"
	"errors"
)

var errEnvelope = errors.New("recipient envelope rejected")

// LabContext binds an envelope to the caller's canonical immutable header
// commitment and slot index. Computing and authenticating that commitment is
// outside this adapter. In particular it must not circularly include the envelope.
type LabContext struct {
	HeaderDigest [32]byte
	Slot         uint32
}

func labInfo(c LabContext) []byte {
	info := []byte("EVA-GALAXY VAULT/QUANTUM/lab-envelope/v1\x00")
	info = append(info, c.HeaderDigest[:]...)
	return binary.BigEndian.AppendUint32(info, c.Slot)
}

// SealLabKey uses only the pinned X-Wing base-mode HPKE suite. The caller must
// establish the recipient public key's trust and supply a fresh random file key.
// This adapter is not FORTRESS, sender authentication or key commitment.
func SealLabKey(publicKey, fileKey []byte, c LabContext) ([]byte, error) {
	if len(publicKey) != LabPublicKeyBytes || len(fileKey) != LabFileKeyBytes || c.Slot >= labSlotLimit {
		return nil, errEnvelope
	}
	pk, err := hpke.MLKEM768X25519().NewPublicKey(publicKey)
	if err != nil {
		return nil, errEnvelope
	}
	out, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), labInfo(c), fileKey)
	if err != nil || len(out) != LabEnvelopeBytes {
		return nil, errEnvelope
	}
	return out, nil
}

// OpenLabKey returns only a laboratory candidate key, not authorisation to
// restore. Slot commitment, full archive verification and signature policy must
// be established separately. Uniform error identity is not constant-time work.
func OpenLabKey(privateKey, envelope []byte, c LabContext) ([]byte, error) {
	if len(privateKey) != LabPrivateKeyBytes || len(envelope) != LabEnvelopeBytes || c.Slot >= labSlotLimit {
		return nil, errEnvelope
	}
	sk, err := hpke.MLKEM768X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, errEnvelope
	}
	out, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), labInfo(c), envelope)
	if err != nil || len(out) != LabFileKeyBytes {
		clear(out) // best effort only; no erasure guarantee
		return nil, errEnvelope
	}
	return out, nil
}
