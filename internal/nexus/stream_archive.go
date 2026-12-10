package nexus

import (
	"context"
	"io"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// LabStreamBuilder is a synchronous trusted laboratory callback, not an
// encryption implementation. It must consume the provisional payload exactly
// once and emit only candidate ciphertext to dst. Neither writer nor consume
// may be retained or used concurrently. A separate complete verifier is required.
type LabStreamBuilder func(ctx context.Context, entries []ContentEntry, consume func(io.Writer) error, dst io.Writer) error

// RunLabStreamArchiveOperation uses bounded source streaming and the existing
// verified output publication path. The lab bounds, trusted private path
// assumptions and complete verifier contract are unchanged. No operational
// credentials or new archive format are provided.
func RunLabStreamArchiveOperation(ctx context.Context, pool *resource.Admission, root string, selected []Entry, destination string, budget LabArchiveBudget, build LabStreamBuilder, verify func(context.Context, io.Reader) error) (LabOutputResult, error) {
	var zero LabOutputResult
	if ctx == nil || ctx.Err() != nil || build == nil || verify == nil || !filepath.IsAbs(root) || !filepath.IsAbs(destination) || filepath.Clean(destination) != destination || budget.Source.Entries == 0 || budget.Source.Entries > MaxLabStageEntries || budget.Source.TotalBytes > MaxLabStageBytes || budget.Source.FileBytes > MaxLabStageBytes || budget.OutputBytes <= 0 || budget.OutputBytes > MaxLabOutputBytes {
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
	return publishLabProducedOutput(ctx, destination, budget.OutputBytes, func(dst io.Writer) error {
		now, err := captureLabParentInfo(filepath.Dir(destination))
		if err != nil || !os.SameFile(parentInfo, now) {
			return errLabOutput
		}
		used, closed := false, false
		var streamErr error
		consume := func(w io.Writer) error {
			if closed || used {
				streamErr = errLabOutput
				return streamErr
			}
			used = true
			streamErr = plan.StreamLabPayload(ctx, entries, budget.Source, w)
			return streamErr
		}
		// Keep the manifest used for source checking separate from the builder copy.
		defer func() { closed = true }()
		err = build(ctx, append([]ContentEntry(nil), entries...), consume, dst)
		closed = true
		if err != nil {
			return err
		}
		if !used || streamErr != nil || plan.Recheck(ctx) != nil {
			return errLabOutput
		}
		return nil
	}, verify)
}

// ArchiveStream applies the same staging, disk accounting and journal rules to
// the synthetic streaming builder. All participants must share this owner.
// A panic leaves the synced journal intent pending and disk charged.
func (s *JournaledStaging) ArchiveStream(ctx context.Context, id resource.JournalID, costs LabLifecycleCosts, root string, selected []Entry, destination string, budget LabArchiveBudget, build LabStreamBuilder, verify func(context.Context, io.Reader) error) (LabOutputResult, func() error, error) {
	release, err := s.begin(ctx, id, costs)
	if err != nil {
		return LabOutputResult{}, nil, err
	}
	defer release()
	result, clear, err := s.capacity.archiveStream(ctx, costs, root, selected, destination, budget, build, verify)
	reconcile, err := s.finish(id, result.Residue != "", clear, err)
	return result, reconcile, err
}

func (s *StagingCapacity) archiveStream(ctx context.Context, costs LabLifecycleCosts, root string, selected []Entry, destination string, budget LabArchiveBudget, build LabStreamBuilder, verify func(context.Context, io.Reader) error) (result LabOutputResult, reconcile func() error, err error) {
	if !filepath.IsAbs(destination) || filepath.Clean(destination) != destination || budget.OutputBytes <= 0 || budget.OutputBytes > MaxLabOutputBytes || budget.Source.TotalBytes > MaxLabStageBytes || costs.DiskBytes < uint64(budget.OutputBytes) {
		return result, nil, errLabOutput
	}
	release, err := s.acquire(ctx, filepath.Dir(destination), costs)
	if err != nil {
		return result, nil, err
	}
	defer release()
	finish, clear, err := s.pool.ReserveLifecycle(ctx, resource.Budget{MemoryBytes: costs.MemoryBytes, DiskBytes: costs.DiskBytes, WorkUnits: budget.Source.TotalBytes + uint64(budget.OutputBytes)})
	if err != nil {
		return result, nil, err
	}
	completed := false
	defer func() {
		retain := !completed || result.Residue != ""
		finish(retain)
		if retain {
			reconcile = clear
		}
	}()
	result, err = RunLabStreamArchiveOperation(ctx, s.inner, root, selected, destination, budget, build, verify)
	completed = true
	return
}
