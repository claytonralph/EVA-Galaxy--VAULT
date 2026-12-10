package nexus

import (
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// LabLifecycleCosts are declared allowances, not actual heap or disk usage.
// Disk must cover the logical output ceiling plus caller-assessed overhead.
// The retained charge covers staging residue, not final published files.
// The existing private, stable path and trusted callback assumptions apply.
type LabLifecycleCosts struct {
	MemoryBytes uint64
	DiskBytes   uint64
}

// RunAccountedLabArchive holds a shared multidimensional reservation over the
// existing laboratory archive operation and cleanup. The inner byte admission
// remains in force. A nonnil reconciliation function indicates retained disk
// allowance; call it only after independent evidence resolves the residue.
// No credential authority, automatic cleanup or new archive format is provided.
func RunAccountedLabArchive(ctx context.Context, pool *resource.BudgetPool, inner *resource.Admission, costs LabLifecycleCosts, root string, selected []Entry, destination string, budget LabArchiveBudget, build func(context.Context, []ContentEntry, []byte) ([]byte, error), verify func(context.Context, io.Reader) error) (result LabOutputResult, reconcile func() error, err error) {
	if costs.MemoryBytes == 0 || budget.OutputBytes <= 0 || budget.OutputBytes > MaxLabOutputBytes || budget.Source.TotalBytes > MaxLabStageBytes || costs.DiskBytes < uint64(budget.OutputBytes) {
		return result, nil, errLabOutput
	}
	finish, clearCharge, err := pool.ReserveLifecycle(ctx, resource.Budget{MemoryBytes: costs.MemoryBytes, DiskBytes: costs.DiskBytes, WorkUnits: budget.Source.TotalBytes + uint64(budget.OutputBytes)})
	if err != nil {
		return result, nil, err
	}
	completed := false
	defer func() {
		retain := !completed || result.Residue != ""
		finish(retain)
		if retain {
			reconcile = clearCharge
		}
	}()
	result, err = RunLabArchiveOperation(ctx, inner, root, selected, destination, budget, build, verify)
	completed = true
	return
}

// RunAccountedLabRestore applies the same accounting to the existing bounded
// restore operation. The trusted callback retains its complete authentication
// and cleanup contract. An empty logical tree still needs a nonzero disk charge.
// A panic conservatively retains the disk charge; no recovery API is implied.
func RunAccountedLabRestore(ctx context.Context, pool *resource.BudgetPool, inner *resource.Admission, costs LabLifecycleCosts, source io.Reader, budget LabRestoreOperationBudget, parent, name string, restore func(context.Context, io.Reader, RestoreBudget, string, string) (LabTreePublication, error)) (result LabTreePublication, reconcile func() error, err error) {
	if costs.MemoryBytes == 0 || costs.DiskBytes == 0 || budget.InputBytes <= 0 || budget.InputBytes > MaxLabOutputBytes || budget.Restore.TotalBytes > MaxLabStageBytes || costs.DiskBytes < budget.Restore.TotalBytes {
		return result, nil, errManifest
	}
	finish, clearCharge, err := pool.ReserveLifecycle(ctx, resource.Budget{MemoryBytes: costs.MemoryBytes, DiskBytes: costs.DiskBytes, WorkUnits: uint64(budget.InputBytes) + budget.Restore.TotalBytes})
	if err != nil {
		return result, nil, err
	}
	completed := false
	defer func() {
		retain := !completed || result.Residue != ""
		finish(retain)
		if retain {
			reconcile = clearCharge
		}
	}()
	result, err = RunLabRestoreOperation(ctx, inner, source, budget, parent, name, restore)
	completed = true
	return
}
