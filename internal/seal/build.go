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

// BuildLabCapsule creates and self-verifies the existing VLC1 laboratory
// capsule, with independently supplied fresh data and metadata keys. Sign
// receives only the public ciphertext statement, never plaintext or keys.
// The caller owns key generation, signer trust, immutable inputs and callback
// deadlines. This bounded in-memory writer is not the final Reduced Native
// format; it has no recipient envelopes, credential handling or file API.
func BuildLabCapsule(ctx context.Context, source io.Reader, entries []nexus.ContentEntry, budget nexus.RestoreBudget, dataKey, metadataKey, publicKey []byte, sign func([]byte) ([]byte, error)) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || source == nil || sign == nil || len(dataKey) != 32 || len(metadataKey) != 32 || subtle.ConstantTimeCompare(dataKey, metadataKey) == 1 || len(publicKey) != 1952 {
		return nil, errStatement
	}
	budget.Entries = min(budget.Entries, nexus.MaxLabStageEntries)
	budget.TotalBytes = min(budget.TotalBytes, nexus.MaxLabStageBytes)
	budget.FileBytes = min(budget.FileBytes, nexus.MaxLabStageBytes)
	metadata, err := nexus.EncodeLabContentManifest(ctx, entries, budget, maxPrivateMetadata)
	if err != nil {
		return nil, errStatement
	}
	defer clear(metadata)
	wire, err := aegis.BuildLabTranscript(ctx, source, dataKey, entries, budget)
	if err != nil {
		return nil, errStatement
	}
	digest := sha256.Sum256(wire)
	block, err := aes.NewCipher(metadataKey)
	if err != nil {
		return nil, errStatement
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, errStatement
	}
	envelope := aead.Seal(nil, nil, metadata, privateContext(digest))
	if ctx.Err() != nil {
		return nil, errStatement
	}
	signature, err := sign(privateStatement(envelope, digest))
	if err != nil || len(signature) != 3309 || ctx.Err() != nil {
		return nil, errStatement
	}
	out := make([]byte, 0, capsulePrefixBytes+len(envelope)+len(wire))
	out = binary.BigEndian.AppendUint32(append(out, "VLC1"...), uint32(len(envelope)))
	for _, part := range [][]byte{digest[:], publicKey, signature, envelope, wire} {
		out = append(out, part...)
	}
	fp := sha256.Sum256(publicKey)
	if _, err := VerifyLabCapsule(ctx, bytes.NewReader(out), dataKey, metadataKey, &fp, budget); err != nil || ctx.Err() != nil {
		return nil, errStatement
	}
	return out, nil
}
