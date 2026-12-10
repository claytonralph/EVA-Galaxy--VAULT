package nexus

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// LabArchiveBudget accounts for declared input and output ceilings. It is not
// a measurement of peak memory, disk usage or cryptographic work.
type LabArchiveBudget struct {
	Source      RestoreBudget
	OutputBytes int64
}

// RunLabArchiveOperation is an internal laboratory composition boundary. The
// trusted callbacks must implement the existing supplied-key lab builder and
// complete verifier. No credentials, key storage, format or CLI are provided.
// Only explicit selections under a trusted, stable root are admitted. Output
// must be outside that root and in a private, stable, exclusively owned parent.
// Callbacks must not retain or modify the supplied private payload or manifest.
// All participating operations must share the same admission pool. Declared
// bytes account for one input ceiling and one output ceiling, not actual memory.
func RunLabArchiveOperation(ctx context.Context, pool *resource.Admission, root string, selected []Entry, destination string, budget LabArchiveBudget, build func(context.Context, []ContentEntry, []byte) ([]byte, error), verify func(context.Context, io.Reader) error) (LabOutputResult, error) {
	var zero LabOutputResult
	if ctx == nil || ctx.Err() != nil || build == nil || verify == nil || !filepath.IsAbs(root) || !filepath.IsAbs(destination) || filepath.Clean(destination) != destination || budget.Source.Entries == 0 || budget.Source.Entries > 4096 || budget.Source.TotalBytes > 64<<20 || budget.Source.FileBytes > 64<<20 || budget.OutputBytes <= 0 || budget.OutputBytes > MaxLabOutputBytes {
		return zero, errLabOutput
	}
	release, err := pool.TryReserve(ctx, budget.Source.TotalBytes+uint64(budget.OutputBytes))
	if err != nil {
		return zero, err
	}
	defer release()
	plan, entries, parentInfo, err := prepareLabArchive(ctx, root, selected, destination, budget.Source)
	if err != nil {
		return zero, err
	}
	parent := filepath.Dir(destination)
	payload, err := plan.ReadLabPayload(ctx, entries, budget.Source)
	if err != nil {
		return zero, err
	}
	defer clear(payload)
	wire, err := build(ctx, entries, payload)
	if err != nil {
		return zero, err
	}
	if ctx.Err() != nil || len(wire) == 0 || int64(len(wire)) > budget.OutputBytes || plan.Recheck(ctx) != nil {
		return zero, errLabOutput
	}
	now, err := captureLabParentInfo(parent)
	if err != nil || !os.SameFile(parentInfo, now) {
		return zero, errLabOutput
	}
	return publishLabVerifiedOutput(ctx, destination, bytes.NewReader(wire), budget.OutputBytes, verify)
}

// Shared preparation preserves the existing source and destination checks.
func prepareLabArchive(ctx context.Context, root string, selected []Entry, destination string, budget RestoreBudget) (*LabSourcePlan, []ContentEntry, os.FileInfo, error) {
	root = filepath.Clean(root)
	parent := filepath.Dir(destination)
	if parent == destination {
		return nil, nil, nil, errLabOutput
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, nil, nil, errLabOutput
	}
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, nil, nil, errLabOutput
	}
	rel, err := filepath.Rel(resolvedRoot, resolvedParent)
	if err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return nil, nil, nil, errLabOutput
	}
	parentInfo, err := captureLabParentInfo(parent)
	if err != nil {
		return nil, nil, nil, errLabOutput
	}
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		return nil, nil, nil, errLabOutput
	}
	plan, err := PlanLabSelection(ctx, root, selected, budget)
	if err != nil {
		return nil, nil, nil, err
	}
	entries, err := plan.LabContentManifest(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	return plan, entries, parentInfo, nil
}
