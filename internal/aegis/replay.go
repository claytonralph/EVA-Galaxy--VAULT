package aegis

import (
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// ReplayAuthenticatedLabTranscript is for a trusted, already completely
// authenticated immutable ciphertext snapshot. The sink is provisional and
// must discard all output on any error. The second pass independently checks
// each record, logical mapping, terminal, EOF and authenticated commitment.
// This is not a credential route or permission to expose provisional plaintext.
func ReplayAuthenticatedLabTranscript(ctx context.Context, source io.Reader, dst io.Writer, key []byte, entries []nexus.ContentEntry, budget nexus.RestoreBudget, expected TranscriptEvidence) error {
	if ctx == nil || ctx.Err() != nil || source == nil || dst == nil || len(key) != 32 || len(entries) > nexus.MaxLabStageEntries {
		return errRecord
	}
	budget.TotalBytes = min(budget.TotalBytes, labMaxBytes)
	budget.FileBytes = min(budget.FileBytes, labMaxBytes)
	check, err := nexus.NewLabContentCheck(ctx, entries, budget)
	if err != nil {
		return errRecord
	}
	evidence, err := verifyTranscriptTo(ctx, source, key, check, nil, &bounded.Writer{Context: ctx, Destination: dst})
	if err != nil || evidence != expected || ctx.Err() != nil {
		return errRecord
	}
	return nil
}
