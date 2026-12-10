package nexus

import (
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

// VerifyLabRestoreContent returns a parent-first plan only after all logical
// bytes match the supplied manifest. It is not authentication, extraction or
// permission to publish. The caller must supply immutable authenticated metadata
// and a separately verified stream before any future filesystem operation.
// A blocked Read requires a caller-managed deadline. No files are written.
func VerifyLabRestoreContent(ctx context.Context, source io.Reader, entries []ContentEntry, budget RestoreBudget) ([]PlannedEntry, error) {
	if ctx == nil || ctx.Err() != nil || source == nil || len(entries) > MaxEntries || uint64(len(entries)) > uint64(budget.Entries) {
		return nil, errManifest
	}
	check, err := NewLabContentCheck(ctx, entries, budget)
	if err != nil {
		return nil, errManifest
	}
	declared := make([]PlannedEntry, len(entries))
	for i, e := range entries {
		declared[i] = e.PlannedEntry
	}
	plan, err := PlanLabRestore(ctx, declared, budget)
	if err != nil {
		return nil, errManifest
	}
	var remaining uint64
	for _, e := range plan {
		remaining += e.Bytes // planner already checked aggregate overflow
	}
	r := bounded.Reader{Context: ctx, Source: source}
	var buf [32 << 10]byte
	for {
		// Read at most the declared payload plus one byte to establish EOF.
		limit := uint64(len(buf))
		if remaining < limit {
			limit = remaining + 1
		}
		n, readErr := r.Read(buf[:int(limit)])
		if uint64(n) > remaining || check.Consume(buf[:n]) != nil {
			return nil, errManifest
		}
		remaining -= uint64(n)
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, errManifest
		}
	}
	if remaining != 0 || check.Finish() != nil || ctx.Err() != nil {
		return nil, errManifest
	}
	return plan, nil
}
