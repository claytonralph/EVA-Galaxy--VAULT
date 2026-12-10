package seal

import (
	"context"
	"crypto/sha256"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

// MaxLabInspectionBytes is a provisional ciphertext-only inspection budget.
// This includes framing overhead above the existing 64 MiB plaintext budget.
const MaxLabInspectionBytes int64 = 65 << 20

// InspectionEvidence attests ONLY to a trusted signature and matching bytes.
// It says nothing about credentials, AEAD tags, metadata validity, completeness
// of logical files, or suitability for extraction.
type InspectionEvidence struct {
	CiphertextSHA256  [32]byte
	CiphertextBytes   int64
	SignerFingerprint [32]byte
}

// InspectLabPrivateBundle verifies signed ciphertext commitments without any
// secret keys. All inputs must remain immutable. No plaintext or file access.
// A separately authenticated full verification is mandatory before restoration.
func InspectLabPrivateBundle(ctx context.Context, source io.Reader, envelope, publicKey, signature []byte, commitment [32]byte, trusted *[32]byte, maxBytes int64) (InspectionEvidence, error) {
	if ctx == nil || ctx.Err() != nil || trusted == nil || maxBytes <= 0 || maxBytes > MaxLabInspectionBytes || len(envelope) < 8+privateOverhead || len(envelope) > maxPrivateMetadata+privateOverhead {
		return InspectionEvidence{}, errStatement
	}
	result, err := VerifyLabStatement(privateStatement(envelope, commitment), publicKey, signature, trusted)
	if err != nil || !result.Trusted || ctx.Err() != nil {
		return InspectionEvidence{}, errStatement
	}
	h := sha256.New()
	r := bounded.Reader{Context: ctx, Source: source}
	n, err := io.Copy(h, io.LimitReader(r, maxBytes+1))
	if err != nil || n == 0 || n > maxBytes || ctx.Err() != nil {
		return InspectionEvidence{}, errStatement
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	if digest != commitment {
		return InspectionEvidence{}, errStatement
	}
	return InspectionEvidence{CiphertextSHA256: digest, CiphertextBytes: n, SignerFingerprint: result.Fingerprint}, nil
}
