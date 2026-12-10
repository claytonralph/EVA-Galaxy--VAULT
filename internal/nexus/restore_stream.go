package nexus

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// LabStreamRestoreResult separates committed plaintext publication from
// remaining temporary ciphertext or plaintext staging residue.
type LabStreamRestoreResult struct {
	Tree           LabTreePublication
	ScratchResidue string
}

// RestoreStreamWithScratch snapshots a bounded ciphertext input into private
// scratch, then invokes a trusted restorer which completely authenticates
// that snapshot before plaintext staging and verifies replay before commit.
// Both scratch and logical restore allowances are reserved through cleanup.
// Stable exclusively owned paths and synchronous callbacks remain required.
func (s *JournaledStaging) RestoreStreamWithScratch(ctx context.Context, id resource.JournalID, costs LabLifecycleCosts, source io.Reader, budget LabRestoreOperationBudget, parent, name string, restore func(context.Context, io.ReadSeeker, RestoreBudget, string, string) (LabTreePublication, error)) (result LabStreamRestoreResult, reconcile func() error, err error) {
	if source == nil || restore == nil || budget.InputBytes <= 0 || budget.InputBytes > MaxLabOutputBytes || budget.Restore.Entries > MaxLabStageEntries || budget.Restore.TotalBytes > MaxLabStageBytes || budget.Restore.FileBytes > MaxLabStageBytes || costs.DiskBytes < uint64(budget.InputBytes)+budget.Restore.TotalBytes || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || !validComponent(name) || strings.Contains(name, "/") || strings.HasPrefix(strings.ToLower(name), ".eva-tree-") {
		return result, nil, errManifest
	}
	release, err := s.begin(ctx, id, costs)
	if err != nil {
		return result, nil, err
	}
	defer release()
	result, clear, err := s.capacity.restoreScratch(ctx, costs, source, budget, parent, name, restore)
	reconcile, err = s.finish(id, result.Tree.Residue != "" || result.ScratchResidue != "", clear, err)
	return
}
func (s *StagingCapacity) restoreScratch(ctx context.Context, costs LabLifecycleCosts, source io.Reader, budget LabRestoreOperationBudget, parent, name string, restore func(context.Context, io.ReadSeeker, RestoreBudget, string, string) (LabTreePublication, error)) (result LabStreamRestoreResult, reconcile func() error, err error) {
	release, err := s.acquire(ctx, parent, costs)
	if err != nil {
		return result, nil, err
	}
	defer release()
	finish, clear, err := s.pool.ReserveLifecycle(ctx, resource.Budget{MemoryBytes: costs.MemoryBytes, DiskBytes: costs.DiskBytes, WorkUnits: 3*uint64(budget.InputBytes) + budget.Restore.TotalBytes})
	if err != nil {
		return result, nil, err
	}
	completed := false
	defer func() {
		retain := !completed || result.Tree.Residue != "" || result.ScratchResidue != ""
		finish(retain)
		if retain {
			reconcile = clear
		}
	}()
	inner, err := s.inner.TryReserve(ctx, uint64(budget.InputBytes)+budget.Restore.TotalBytes)
	if err != nil {
		completed = true
		return result, nil, err
	}
	defer inner()
	initial, err := captureLabParentInfo(parent)
	if err != nil {
		completed = true
		return result, nil, errManifest
	}
	dest := filepath.Join(parent, name)
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		completed = true
		return result, nil, errManifest
	}
	result.ScratchResidue, err = withLabScratch(ctx, parent, budget.InputBytes, func(scratch io.ReadWriteSeeker) error {
		r := bounded.Reader{Context: ctx, Source: source}
		n, e := io.Copy(scratch, io.LimitReader(r, budget.InputBytes))
		if e != nil || n == 0 {
			return errManifest
		}
		var tail [1]byte
		if n, e := r.Read(tail[:]); n != 0 || e != io.EOF || ctx.Err() != nil {
			return errManifest
		}
		current, e := captureLabParentInfo(parent)
		if e != nil || !os.SameFile(initial, current) {
			return errManifest
		}
		if _, e := os.Lstat(dest); !os.IsNotExist(e) {
			return errManifest
		}
		if n, e := scratch.Seek(0, io.SeekStart); n != 0 || e != nil {
			return errManifest
		}
		result.Tree, e = restore(ctx, scratch, budget.Restore, parent, name)
		return e
	})
	completed = true
	return
}
