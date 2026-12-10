package application

import (
	"context"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// PreflightAdmittedSources is the multidimensional admission counterpart of
// PreflightSources. The application owner supplies a declared planning memory
// allowance and a shared pool. Work is charged at the fixed laboratory logical
// byte ceiling, a conservative accounting convention rather than CPU time.
// This read-only operation reserves no output disk space. It does not read
// payloads, confer archive authority or enforce actual heap consumption.
func PreflightAdmittedSources(ctx context.Context, pool *resource.BudgetPool, root string, selected []nexus.Entry, memoryBytes uint64) (SourceReport, error) {
	var zero SourceReport
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(root) || len(selected) == 0 || len(selected) > nexus.MaxLabStageEntries || memoryBytes == 0 {
		return zero, ErrPreflight
	}
	budget := nexus.RestoreBudget{Entries: nexus.MaxLabStageEntries, TotalBytes: nexus.MaxLabStageBytes, FileBytes: nexus.MaxLabStageBytes}
	release, err := pool.Reserve(ctx, resource.Budget{MemoryBytes: memoryBytes, WorkUnits: budget.TotalBytes})
	if err != nil {
		return zero, ErrPreflight
	}
	defer release()
	return preflightSources(ctx, root, selected, budget)
}
