package aegis

import (
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// OpenLabMappedTranscript returns a bounded private plaintext buffer only
// after complete record, terminal, logical-file and expected ciphertext
// digest verification. The expected digest and entries MUST originate from
// independently authenticated metadata. Caller owns the buffer and lifetime.
// This is a trusted-endpoint laboratory API, not a credential verifier.
// Clearing memory is best effort, not a secure-erasure guarantee.
func OpenLabMappedTranscript(ctx context.Context, r io.Reader, key []byte, entries []nexus.ContentEntry, budget nexus.RestoreBudget, expected [32]byte) ([]byte, TranscriptEvidence, error) {
	if ctx == nil || ctx.Err() != nil || r == nil || len(key) != 32 || len(entries) > nexus.MaxLabStageEntries {
		return nil, TranscriptEvidence{}, errRecord
	}
	budget.TotalBytes = min(budget.TotalBytes, labMaxBytes)
	budget.FileBytes = min(budget.FileBytes, labMaxBytes)
	check, err := nexus.NewLabContentCheck(ctx, entries, budget)
	if err != nil {
		return nil, TranscriptEvidence{}, errRecord
	}
	var total uint64
	for _, entry := range entries {
		total += entry.Bytes
	}
	out := make([]byte, 0, int(total))
	evidence, err := verifyTranscript(ctx, r, key, check, &out)
	if err != nil || evidence.CiphertextSHA256 != expected || uint64(len(out)) != total || ctx.Err() != nil {
		clear(out)
		return nil, TranscriptEvidence{}, errRecord
	}
	return out, evidence, nil
}
