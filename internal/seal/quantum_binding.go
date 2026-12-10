package seal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/quantum"
)

// MaxLabQuantumCapsuleBytes includes the inner capsule's private metadata and
// fixed header above its existing ciphertext inspection budget.
const MaxLabQuantumCapsuleBytes = int64(capsulePrefixBytes+maxPrivateMetadata+privateOverhead) + MaxLabInspectionBytes

// VerifyLabQuantumStream authenticates public envelope metadata and a declared
// complete-capsule digest before reading any capsule bytes. It then verifies
// the pinned inner signature and hashes the actual bounded ciphertext stream.
// No credential handling, decryption, restoration or partial evidence.
// The outer caller supplies immutable metadata, an independent sender pin,
// the expected exact capsule length and an explicit resource budget. The
// signature binds the digest, which commits to all bytes; length is separately
// checked against the actual stream. A blocked Read needs external deadlines.
// This is a laboratory interface, not a released container encoding.
func VerifyLabQuantumStream(ctx context.Context, header []byte, envelopes [][]byte, source io.Reader, length, maxBytes int64, expected [32]byte, publicKey, signature []byte, pin *[32]byte) (InspectionEvidence, error) {
	var zero InspectionEvidence
	if ctx == nil || ctx.Err() != nil || source == nil || pin == nil || length <= 0 || maxBytes <= 0 || maxBytes > MaxLabQuantumCapsuleBytes || length > maxBytes {
		return zero, errStatement
	}
	h, err := quantum.DecodeLabHeader(header)
	if err != nil || h.Sender != *pin {
		return zero, errStatement
	}
	statement, err := quantum.LabEnvelopeStatement(h, envelopes, expected)
	if err != nil || ctx.Err() != nil {
		return zero, errStatement
	}
	status, err := VerifyLabSender(statement, publicKey, signature, LabSenderPolicy{Pinned: pin})
	if err != nil || status != SenderSignedPinned || ctx.Err() != nil {
		return zero, errStatement
	}
	r := bounded.Reader{Context: ctx, Source: source}
	limited := &io.LimitedReader{R: r, N: length}
	digest := sha256.New()
	result, err := InspectLabCapsule(ctx, io.TeeReader(limited, digest), pin, MaxLabInspectionBytes)
	if err != nil || limited.N != 0 || ctx.Err() != nil {
		return zero, errStatement
	}
	var actual [32]byte
	copy(actual[:], digest.Sum(nil))
	if actual != expected {
		return zero, errStatement
	}
	var trailing [1]byte
	if n, err := r.Read(trailing[:]); n != 0 || err != io.EOF || ctx.Err() != nil {
		return zero, errStatement
	}
	return result, nil
}

// VerifyLabQuantumBinding is the existing in-memory convenience interface.
// It authenticates only signed ciphertext and descriptors, not decryptability.
func VerifyLabQuantumBinding(ctx context.Context, header []byte, envelopes [][]byte, capsule, publicKey, signature []byte, pin *[32]byte) (InspectionEvidence, error) {
	if ctx == nil || ctx.Err() != nil || pin == nil || len(capsule) == 0 || int64(len(capsule)) > MaxLabQuantumCapsuleBytes {
		return InspectionEvidence{}, errStatement
	}
	return VerifyLabQuantumStream(ctx, header, envelopes, bytes.NewReader(capsule), int64(len(capsule)), MaxLabQuantumCapsuleBytes, sha256.Sum256(capsule), publicKey, signature, pin)
}
