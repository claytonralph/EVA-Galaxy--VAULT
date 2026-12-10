package seal

import (
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/quantum"
)

// MaxLabQuantumContainerBytes bounds the complete laboratory container.
const MaxLabQuantumContainerBytes = MaxLabQuantumCapsuleBytes + int64(quantum.MaxLabContainerPrefix)

// InspectLabQuantumContainer reads one complete QLC1 container, authenticates
// the pinned sender and verifies the actual capsule stream and EOF.
// No decryption, credentials, or restoration permission. Caller owns the
// independent sender pin, trusted budget and deadlines for blocking reads.
func InspectLabQuantumContainer(ctx context.Context, source io.Reader, maxBytes int64, pin *[32]byte) (InspectionEvidence, error) {
	var zero InspectionEvidence
	if ctx == nil || ctx.Err() != nil || source == nil || pin == nil || maxBytes <= 0 || maxBytes > MaxLabQuantumContainerBytes {
		return zero, errStatement
	}
	p, err := quantum.ReadLabContainerPrefix(ctx, source, MaxLabQuantumCapsuleBytes, maxBytes)
	if err != nil {
		return zero, errStatement
	}
	return VerifyLabQuantumStream(ctx, p.Header, p.Envelopes, source, p.CapsuleBytes, p.CapsuleBytes, p.CapsuleDigest, p.PublicKey, p.Signature, pin)
}
