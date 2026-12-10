package nexus

import (
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// LabMetadataSummary contains aggregate counts for synthetic NMX2 metadata.
// These are declared sizes, not authenticated content or restorability evidence.
type LabMetadataSummary struct {
	Entries      uint32
	Files        uint32
	Directories  uint32
	LogicalBytes uint64
}

// InspectLabContentMetadata admits a bounded read-only metadata operation.
// The reservation accounts for the maximum encoded metadata length and one
// work unit per admitted record plus the header. These are declared costs,
// not measured peak RAM, CPU or disk use. No filesystem operations, payload
// reads, credential checks or archive publication are performed. The decoded
// path/digest entries are not returned; admission covers parsing and summary.
func InspectLabContentMetadata(ctx context.Context, pool *resource.BudgetPool, source io.Reader, budget RestoreBudget, pathBytes int) (LabMetadataSummary, error) {
	var zero LabMetadataSummary
	if ctx == nil || ctx.Err() != nil || source == nil || pathBytes < 0 || pathBytes > maxMetadata || budget.Entries > MaxLabStageEntries || budget.TotalBytes > MaxLabStageBytes || budget.FileBytes > MaxLabStageBytes {
		return zero, errManifest
	}
	cost := resource.Budget{MemoryBytes: 8 + 43*uint64(budget.Entries) + uint64(pathBytes), WorkUnits: 1 + uint64(budget.Entries)}
	release, err := pool.Reserve(ctx, cost)
	if err != nil {
		return zero, err
	}
	defer release()
	entries, err := decodeLabContentManifest(ctx, source, budget, pathBytes)
	if err != nil {
		return zero, err
	}
	var summary LabMetadataSummary
	for _, entry := range entries {
		if ctx.Err() != nil {
			return zero, errManifest
		}
		summary.Entries++
		if entry.Directory {
			summary.Directories++
		} else {
			summary.Files++
			summary.LogicalBytes += entry.Bytes
		}
	}
	if ctx.Err() != nil {
		return zero, errManifest
	}
	return summary, nil
}
