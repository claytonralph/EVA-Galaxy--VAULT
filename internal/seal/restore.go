package seal

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/aegis"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// RestoreLabCapsule connects the existing signed VLC1 laboratory capsule to
// verified NEXUS directory publication. All ciphertext and logical file
// checks must finish before any filesystem staging begins. Caller supplies
// trusted signer pin, fresh archive-specific keys and an exclusively
// controlled stable private parent. No credential processing or production
// format is provided. Bounded plaintext is held in trusted-process memory;
// this is not large-file streaming or guaranteed memory erasure.
func RestoreLabCapsule(ctx context.Context, source io.Reader, dataKey, metadataKey []byte, trusted *[32]byte, budget nexus.RestoreBudget, parent, name string) (nexus.LabTreePublication, error) {
	var zero nexus.LabTreePublication
	if ctx == nil || ctx.Err() != nil || source == nil || trusted == nil || len(dataKey) != 32 || len(metadataKey) != 32 || subtle.ConstantTimeCompare(dataKey, metadataKey) == 1 {
		return zero, errStatement
	}
	budget.Entries = min(budget.Entries, nexus.MaxLabStageEntries)
	budget.TotalBytes = min(budget.TotalBytes, nexus.MaxLabStageBytes)
	budget.FileBytes = min(budget.FileBytes, nexus.MaxLabStageBytes)
	h, err := readLabCapsuleHeader(ctx, source)
	if err != nil {
		return zero, errStatement
	}
	sender, err := VerifyLabSender(privateStatement(h.envelope, h.commitment), h.publicKey[:], h.signature[:], LabSenderPolicy{Pinned: trusted})
	if err != nil || sender != SenderSignedPinned || ctx.Err() != nil {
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
	metadata, err := aead.Open(nil, nil, h.envelope, privateContext(h.commitment))
	if err != nil {
		return zero, errStatement
	}
	defer clear(metadata)
	entries, err := nexus.DecodeLabContentManifest(ctx, bytes.NewReader(metadata), budget)
	if err != nil {
		return zero, errStatement
	}
	plain, _, err := aegis.OpenLabMappedTranscript(ctx, source, dataKey, entries, budget, h.commitment)
	if err != nil {
		return zero, errStatement
	}
	defer clear(plain)
	if ctx.Err() != nil {
		return zero, errStatement
	}
	return nexus.PublishLabTree(ctx, parent, name, bytes.NewReader(metadata), bytes.NewReader(plain), budget)
}
