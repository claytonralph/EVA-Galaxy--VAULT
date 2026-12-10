// Package application provides read-only laboratory application services.
package application

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

var ErrPreflight = errors.New("laboratory source preflight rejected")

// SourceReport contains aggregate metadata only. It is not a content integrity
// or restorability claim and contains no selected paths or file digests.
type SourceReport struct {
	Entries          int    `json:"entries"`
	Files            int    `json:"files"`
	Directories      int    `json:"directories"`
	LogicalBytes     uint64 `json:"logical_bytes"`
	ContentIntegrity string `json:"content_integrity"`
	ArchiveCreated   bool   `json:"archive_created"`
}

// PreflightSources admits explicitly selected metadata under a stable trusted
// root. It does not read file content, write files or confer archive authority.
// The reservation accounts for the declared lab byte ceiling, not actual RAM.
func PreflightSources(ctx context.Context, pool *resource.Admission, root string, selected []nexus.Entry) (SourceReport, error) {
	var zero SourceReport
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(root) || len(selected) == 0 || len(selected) > nexus.MaxLabStageEntries {
		return zero, ErrPreflight
	}
	budget := nexus.RestoreBudget{Entries: nexus.MaxLabStageEntries, TotalBytes: nexus.MaxLabStageBytes, FileBytes: nexus.MaxLabStageBytes}
	release, err := pool.TryReserve(ctx, budget.TotalBytes)
	if err != nil {
		return zero, ErrPreflight
	}
	defer release()
	return preflightSources(ctx, root, selected, budget)
}

func preflightSources(ctx context.Context, root string, selected []nexus.Entry, budget nexus.RestoreBudget) (SourceReport, error) {
	var zero SourceReport
	plan, err := nexus.PlanLabSelection(ctx, root, selected, budget)
	if err != nil {
		return zero, ErrPreflight
	}
	report := SourceReport{ContentIntegrity: "not_checked"}
	for _, e := range plan.Entries() {
		if ctx.Err() != nil {
			return zero, ErrPreflight
		}
		report.Entries++
		if e.Directory {
			report.Directories++
		} else {
			report.Files++
			report.LogicalBytes += e.Bytes
		}
	}
	if ctx.Err() != nil {
		return zero, ErrPreflight
	}
	return report, nil
}
