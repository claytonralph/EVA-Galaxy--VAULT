package resource

import "context"

// ReserveLifecycle admits declared costs and returns two bound operations.
// Finish transfers the full disk allowance to retained accounting when cleanup
// is uncertain, releasing active costs atomically. Reconcile releases only that
// retained allowance, after the trusted owner independently establishes that
// the operation's residue is resolved. Neither function touches the filesystem.
// Finish is idempotent (first outcome wins); reconcile before finish is rejected.
// This accounting is process-local and is not an OS quota or crash journal.
func (p *BudgetPool) ReserveLifecycle(ctx context.Context, b Budget) (finish func(bool), reconcile func() error, err error) {
	if p == nil || ctx == nil || ctx.Err() != nil || b.DiskBytes == 0 {
		return nil, nil, ErrAdmission
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admitLocked(ctx, b) {
		return nil, nil, ErrAdmission
	}
	finished, retained := false, false
	finish = func(keepDisk bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if finished {
			return
		}
		finished = true
		p.active--
		p.used.MemoryBytes -= b.MemoryBytes
		p.used.DiskBytes -= b.DiskBytes
		p.used.WorkUnits -= b.WorkUnits
		if keepDisk {
			p.retainedDisk += b.DiskBytes
			retained = true
		}
	}
	reconcile = func() error {
		p.mu.Lock()
		defer p.mu.Unlock()
		if !finished {
			return ErrAdmission
		}
		if retained {
			p.retainedDisk -= b.DiskBytes
			retained = false
		}
		return nil
	}
	return finish, reconcile, nil
}

// LifecycleSnapshot separates active costs from retained disk allowance in one
// consistent observation. Both charges constrain subsequent disk admission.
func (p *BudgetPool) LifecycleSnapshot() (uint32, Budget, uint64) {
	if p == nil {
		return 0, Budget{}, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active, p.used, p.retainedDisk
}
