package nexus

import (
	"context"
	"io"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/space"
)

// StagingCapacity is an application-owned laboratory coordination boundary.
// All participating archive and restore operations must use the same instance
// and pools. It serializes staging globally, including across different volumes.
// The disk allowance includes staging and assessed overhead; MarginBytes is an
// additional advisory free-space margin, not a retained charge. No credentials,
// persistent recovery or OS allocation guarantees are introduced. Do not copy.
type StagingCapacity struct {
	gate        space.Gate
	pool        *resource.BudgetPool
	inner       *resource.Admission
	marginBytes uint64
}

func NewStagingCapacity(pool *resource.BudgetPool, inner *resource.Admission, marginBytes uint64) *StagingCapacity {
	return &StagingCapacity{pool: pool, inner: inner, marginBytes: marginBytes}
}

func (s *StagingCapacity) acquire(ctx context.Context, parent string, costs LabLifecycleCosts) (func(), error) {
	if s == nil || s.pool == nil || s.inner == nil || costs.MemoryBytes == 0 || costs.DiskBytes == 0 {
		return nil, resource.ErrAdmission
	}
	_, release, err := s.gate.Try(ctx, parent, space.Demand{StagingBytes: costs.DiskBytes, MarginBytes: s.marginBytes})
	return release, err
}

// Archive observes available storage before any source payload reads and holds
// the exclusive lease through existing publication and cleanup. The caller must
// still handle write failures and reconcile residue using the existing contract.
func (s *StagingCapacity) Archive(ctx context.Context, costs LabLifecycleCosts, root string, selected []Entry, destination string, budget LabArchiveBudget, build func(context.Context, []ContentEntry, []byte) ([]byte, error), verify func(context.Context, io.Reader) error) (LabOutputResult, func() error, error) {
	if !filepath.IsAbs(destination) || filepath.Clean(destination) != destination {
		return LabOutputResult{}, nil, errLabOutput
	}
	release, err := s.acquire(ctx, filepath.Dir(destination), costs)
	if err != nil {
		return LabOutputResult{}, nil, err
	}
	defer release()
	return RunAccountedLabArchive(ctx, s.pool, s.inner, costs, root, selected, destination, budget, build, verify)
}

// Restore retains the existing complete authentication and publication contract.
// The free-space observation is not a guarantee of later successful writes.
func (s *StagingCapacity) Restore(ctx context.Context, costs LabLifecycleCosts, source io.Reader, budget LabRestoreOperationBudget, parent, name string, restore func(context.Context, io.Reader, RestoreBudget, string, string) (LabTreePublication, error)) (LabTreePublication, func() error, error) {
	release, err := s.acquire(ctx, parent, costs)
	if err != nil {
		return LabTreePublication{}, nil, err
	}
	defer release()
	return RunAccountedLabRestore(ctx, s.pool, s.inner, costs, source, budget, parent, name, restore)
}
