package seal

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/aegis"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// A deliberately bounded verification-only lab metadata envelope. The
// independent credential/key lifecycle and production format are not defined.
const maxPrivateMetadata = 1 << 20
const privateOverhead = 28

func privateStatement(envelope []byte, transcript [32]byte) []byte {
	h := sha256.Sum256(envelope)
	b := binary.BigEndian.AppendUint64([]byte("VAULT SEAL PRIVATE LAB 01\x00"), uint64(len(envelope)))
	b = append(b, h[:]...)
	return append(b, transcript[:]...)
}

func privateContext(transcript [32]byte) []byte {
	return append([]byte("VAULT PRIVATE METADATA LAB 01\x00"), transcript[:]...)
}

// VerifyLabPrivateBundle verifies trusted ciphertext commitments before opening
// synthetic encrypted metadata. No plaintext, paths or content digests are
// returned. Only the authenticated summary is returned on complete success.
// Keys are supplied by the lab caller; unequal keys are not proof of independent
// derivation. All inputs must remain immutable. Not a writer or extractor.
func VerifyLabPrivateBundle(ctx context.Context, source io.Reader, dataKey, metadataKey, envelope, publicKey, signature []byte, commitment [32]byte, trusted *[32]byte, budget nexus.RestoreBudget) (BundleEvidence, error) {
	evidence, _, err := verifyLabPrivateEntries(ctx, source, dataKey, metadataKey, envelope, publicKey, signature, commitment, trusted, budget)
	return evidence, err
}

// Internal shared verifier. Entries never leave this function on failure.
func verifyLabPrivateEntries(ctx context.Context, source io.Reader, dataKey, metadataKey, envelope, publicKey, signature []byte, commitment [32]byte, trusted *[32]byte, budget nexus.RestoreBudget) (BundleEvidence, []nexus.ContentEntry, error) {
	if ctx == nil || ctx.Err() != nil || trusted == nil || len(dataKey) != 32 || len(metadataKey) != 32 || subtle.ConstantTimeCompare(dataKey, metadataKey) == 1 || len(envelope) < 8+privateOverhead || len(envelope) > maxPrivateMetadata+privateOverhead {
		return BundleEvidence{}, nil, errStatement
	}
	result, err := VerifyLabStatement(privateStatement(envelope, commitment), publicKey, signature, trusted)
	if err != nil || !result.Trusted || ctx.Err() != nil {
		return BundleEvidence{}, nil, errStatement
	}
	block, err := aes.NewCipher(metadataKey)
	if err != nil {
		return BundleEvidence{}, nil, errStatement
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return BundleEvidence{}, nil, errStatement
	}
	metadata, err := aead.Open(nil, nil, envelope, privateContext(commitment))
	if err != nil {
		return BundleEvidence{}, nil, errStatement
	}
	defer clear(metadata)
	entries, err := nexus.DecodeLabContentManifest(ctx, bytes.NewReader(metadata), budget)
	if err != nil {
		return BundleEvidence{}, nil, errStatement
	}
	evidence, err := aegis.VerifyLabMappedTranscript(ctx, source, dataKey, entries, budget)
	if err != nil || evidence.CiphertextSHA256 != commitment || ctx.Err() != nil {
		return BundleEvidence{}, nil, errStatement
	}
	return BundleEvidence{Transcript: evidence, Entries: len(entries)}, entries, nil
}
