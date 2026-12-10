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
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// WriteLabCapsule emits the existing VLC1 format using caller-owned, empty,
// seekable ciphertext-only scratch. Source, scratch and destination must be
// distinct and exclusively owned, with immutable keys and manifest. The caller
// owns scratch capacity, cleanup, deadlines and fresh independent lab keys.
// This function never publishes files or accepts credentials. Output remains
// provisional; discard it on ANY failure and independently verify the actual
// staged output before publication. No whole-transcript buffer is retained by
// this function, but the caller's scratch and destination may allocate memory.
func WriteLabCapsule(ctx context.Context, source io.Reader, scratch io.ReadWriteSeeker, destination io.Writer, entries []nexus.ContentEntry, budget nexus.RestoreBudget, dataKey, metadataKey, publicKey []byte, sign func([]byte) ([]byte, error)) (BundleEvidence, error) {
	var zero BundleEvidence
	if ctx == nil || ctx.Err() != nil || source == nil || scratch == nil || destination == nil || sign == nil || len(dataKey) != 32 || len(metadataKey) != 32 || subtle.ConstantTimeCompare(dataKey, metadataKey) == 1 || len(publicKey) != 1952 {
		return zero, errStatement
	}
	budget.Entries = min(budget.Entries, nexus.MaxLabStageEntries)
	budget.TotalBytes = min(budget.TotalBytes, nexus.MaxLabStageBytes)
	budget.FileBytes = min(budget.FileBytes, nexus.MaxLabStageBytes)
	metadata, err := nexus.EncodeLabContentManifest(ctx, entries, budget, maxPrivateMetadata)
	if err != nil {
		return zero, errStatement
	}
	defer clear(metadata)
	if n, err := scratch.Seek(0, io.SeekEnd); err != nil || n != 0 {
		return zero, errStatement
	}
	if n, err := scratch.Seek(0, io.SeekStart); err != nil || n != 0 {
		return zero, errStatement
	}
	emitted, err := aegis.WriteLabTranscript(ctx, source, scratch, dataKey, entries, budget)
	if err != nil {
		return zero, errStatement
	}
	size, err := scratch.Seek(0, io.SeekEnd)
	if err != nil || size <= 0 || size > MaxLabInspectionBytes {
		return zero, errStatement
	}
	block, err := aes.NewCipher(metadataKey)
	if err != nil {
		return zero, errStatement
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return zero, errStatement
	}
	digest := emitted.CiphertextSHA256
	envelope := aead.Seal(nil, nil, metadata, privateContext(digest))
	if ctx.Err() != nil {
		return zero, errStatement
	}
	signature, err := sign(privateStatement(envelope, digest))
	if err != nil || len(signature) != 3309 || ctx.Err() != nil {
		return zero, errStatement
	}
	prefix := binary.BigEndian.AppendUint32(append(make([]byte, 0, capsulePrefixBytes+len(envelope)), "VLC1"...), uint32(len(envelope)))
	for _, part := range [][]byte{digest[:], publicKey, signature, envelope} {
		prefix = append(prefix, part...)
	}
	if n, err := scratch.Seek(0, io.SeekStart); err != nil || n != 0 {
		return zero, errStatement
	}
	fp := sha256.Sum256(publicKey)
	verified, err := VerifyLabCapsule(ctx, io.MultiReader(bytes.NewReader(prefix), scratch), dataKey, metadataKey, &fp, budget)
	if err != nil || verified.Transcript != emitted || verified.Entries != len(entries) || ctx.Err() != nil {
		return zero, errStatement
	}
	if n, err := scratch.Seek(0, io.SeekStart); err != nil || n != 0 {
		return zero, errStatement
	}
	w := &bounded.Writer{Context: ctx, Destination: destination}
	if _, err := w.Write(prefix); err != nil {
		return zero, errStatement
	}
	if err := bounded.CopyExactDigest(ctx, scratch, w, size, digest); err != nil || ctx.Err() != nil {
		return zero, errStatement
	}
	return verified, nil
}
