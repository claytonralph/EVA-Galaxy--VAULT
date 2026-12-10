package nexus

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// JournaledStaging is an isolated lab coordinator for one trusted owner.
// All participating operations must use this instance. An unresolved journal
// entry prevents new staging, including after restart. No residue is deleted
// or inferred from the journal, which stores no paths. The owner must resolve
// pending records using independently established evidence before resuming.
// Do not use the underlying capacity or journal concurrently outside this
// coordinator. No credential authority, crash-durability or CLI integration.
type JournaledStaging struct {
	mu       sync.Mutex
	capacity *StagingCapacity
	journal  *resource.LifecycleJournal
}

func NewJournaledStaging(capacity *StagingCapacity, journal *resource.LifecycleJournal) *JournaledStaging {
	return &JournaledStaging{capacity: capacity, journal: journal}
}

func (s *JournaledStaging) begin(ctx context.Context, id resource.JournalID, costs LabLifecycleCosts) (func(), error) {
	if s == nil || s.capacity == nil || s.journal == nil || ctx == nil || ctx.Err() != nil || costs.DiskBytes == 0 || costs.MemoryBytes == 0 {
		return nil, resource.ErrJournal
	}
	if !s.mu.TryLock() {
		return nil, resource.ErrAdmission
	}
	release := s.mu.Unlock
	snap, err := s.journal.Snapshot()
	if err != nil || snap.Pending != 0 || snap.Retained != 0 || snap.DiskBytes != 0 || ctx.Err() != nil {
		release()
		return nil, resource.ErrJournal
	}
	if err = s.journal.Begin(id, costs.DiskBytes); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// finish preserves the original operation result; journal failures never turn
// a publication into a reported non-publication. Reconciliation remains an
// explicit accounting action after independently established cleanup.
func (s *JournaledStaging) finish(id resource.JournalID, residue bool, clear func() error, operationErr error) (func() error, error) {
	retain := residue || clear != nil
	if err := s.journal.Finish(id, !retain); err != nil {
		return nil, errors.Join(operationErr, err)
	}
	if !retain {
		return nil, operationErr
	}
	return func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		// The trusted owner must establish cleanup before invoking this function.
		if clear != nil {
			if err := clear(); err != nil {
				return err
			}
		}
		return s.journal.Reconcile(id)
	}, operationErr
}

func (s *JournaledStaging) Archive(ctx context.Context, id resource.JournalID, costs LabLifecycleCosts, root string, selected []Entry, destination string, budget LabArchiveBudget, build func(context.Context, []ContentEntry, []byte) ([]byte, error), verify func(context.Context, io.Reader) error) (LabOutputResult, func() error, error) {
	release, err := s.begin(ctx, id, costs)
	if err != nil {
		return LabOutputResult{}, nil, err
	}
	defer release()
	// A panic leaves the synced intent pending. Do not recover or clear it.
	result, clear, err := s.capacity.Archive(ctx, costs, root, selected, destination, budget, build, verify)
	reconcile, err := s.finish(id, result.Residue != "", clear, err)
	return result, reconcile, err
}
func (s *JournaledStaging) Restore(ctx context.Context, id resource.JournalID, costs LabLifecycleCosts, source io.Reader, budget LabRestoreOperationBudget, parent, name string, restore func(context.Context, io.Reader, RestoreBudget, string, string) (LabTreePublication, error)) (LabTreePublication, func() error, error) {
	release, err := s.begin(ctx, id, costs)
	if err != nil {
		return LabTreePublication{}, nil, err
	}
	defer release()
	result, clear, err := s.capacity.Restore(ctx, costs, source, budget, parent, name, restore)
	reconcile, err := s.finish(id, result.Residue != "", clear, err)
	return result, reconcile, err
}
