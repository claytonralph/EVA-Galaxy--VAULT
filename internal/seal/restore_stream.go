package seal

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/aegis"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// RestoreLabCapsuleSeekable authenticates the complete ciphertext snapshot
// before any plaintext staging. The caller must exclusively own an immutable
// seekable snapshot at offset zero. The second pass rechecks the full mapped
// transcript before signalling EOF; the existing tree publisher cannot commit
// until that EOF. No credential processing, new format or production authority.
func RestoreLabCapsuleSeekable(ctx context.Context, source io.ReadSeeker, dataKey, metadataKey []byte, trusted *[32]byte, budget nexus.RestoreBudget, parent, name string) (nexus.LabTreePublication, error) {
	var zero nexus.LabTreePublication
	if ctx == nil || ctx.Err() != nil || source == nil || trusted == nil || len(dataKey) != 32 || len(metadataKey) != 32 || subtle.ConstantTimeCompare(dataKey, metadataKey) == 1 {
		return zero, errStatement
	}
	budget.Entries = min(budget.Entries, nexus.MaxLabStageEntries)
	budget.TotalBytes = min(budget.TotalBytes, nexus.MaxLabStageBytes)
	budget.FileBytes = min(budget.FileBytes, nexus.MaxLabStageBytes)
	if n, e := source.Seek(0, io.SeekStart); e != nil || n != 0 {
		return zero, errStatement
	}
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
	expected, err := aegis.VerifyLabMappedTranscript(ctx, source, dataKey, entries, budget)
	if err != nil || expected.CiphertextSHA256 != h.commitment || ctx.Err() != nil {
		return zero, errStatement
	}
	// The scratch interface permits only rewind/end seeks; read the exact
	// authenticated prefix again and require byte-for-byte correspondence.
	if n, e := source.Seek(0, io.SeekStart); e != nil || n != 0 {
		return zero, errStatement
	}
	replay, err := readLabCapsuleHeader(ctx, source)
	if err != nil || replay.commitment != h.commitment || replay.publicKey != h.publicKey || replay.signature != h.signature || !bytes.Equal(replay.envelope, h.envelope) || ctx.Err() != nil {
		return zero, errStatement
	}
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		var e error
		defer func() {
			if recover() != nil {
				e = errStatement
			}
			_ = w.CloseWithError(e)
			done <- e
		}()
		e = aegis.ReplayAuthenticatedLabTranscript(ctx, source, w, dataKey, entries, budget, expected)
	}()
	// Close and join even on early rejection or panic. The producer's error is
	// delivered before EOF, so PublishLabTree cannot commit incomplete replay.
	return publishReplay(ctx, r, done, parent, name, metadata, budget)
}

func publishReplay(ctx context.Context, r *io.PipeReader, done <-chan error, parent, name string, metadata []byte, budget nexus.RestoreBudget) (result nexus.LabTreePublication, err error) {
	defer func() { _ = r.Close(); err = errors.Join(err, <-done) }()
	return nexus.PublishLabTree(ctx, parent, name, bytes.NewReader(metadata), r, budget)
}
