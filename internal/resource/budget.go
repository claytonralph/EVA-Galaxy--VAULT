package resource

import (
	"context"
	"sync"
)

// Budget describes declared operation costs, not measured OS consumption.
// Zero capacity for a dimension prohibits nonzero reservations in it.
type Budget struct {
	MemoryBytes uint64
	DiskBytes   uint64
	WorkUnits   uint64
}

// BudgetPool independently accounts for memory, disk, work and concurrency.
// Units and limits must be set by the owning application; no credential work
// or actual allocation is performed here. Do not copy after first use.
type BudgetPool struct {
	mu           sync.Mutex
	limit        Budget
	active       uint32
	max          uint32
	used         Budget
	retainedDisk uint64
}

func NewBudgetPool(max uint32, limit Budget) *BudgetPool {
	return &BudgetPool{max: max, limit: limit}
}

// Reserve atomically admits all dimensions or none. It never waits for
// capacity. Hold the returned reservation until cleanup completes.
func (p *BudgetPool) Reserve(ctx context.Context, b Budget) (func(), error) {
	if p == nil || ctx == nil || ctx.Err() != nil || b == (Budget{}) {
		return nil, ErrAdmission
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admitLocked(ctx, b) {
		return nil, ErrAdmission
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.active--
			p.used.MemoryBytes -= b.MemoryBytes
			p.used.DiskBytes -= b.DiskBytes
			p.used.WorkUnits -= b.WorkUnits
		})
	}, nil
}

// Snapshot returns one consistent observation of declared active costs.
func (p *BudgetPool) Snapshot() (uint32, Budget) {
	if p == nil {
		return 0, Budget{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active, p.used
}

// The caller must hold p.mu and validate ctx and nonzero cost.
func (p *BudgetPool) admitLocked(ctx context.Context, b Budget) bool {
	if ctx.Err() != nil || p.active >= p.max || b.MemoryBytes > p.limit.MemoryBytes-p.used.MemoryBytes || b.DiskBytes > p.limit.DiskBytes-p.used.DiskBytes-p.retainedDisk || b.WorkUnits > p.limit.WorkUnits-p.used.WorkUnits {
		return false
	}
	p.active++
	p.used.MemoryBytes += b.MemoryBytes
	p.used.DiskBytes += b.DiskBytes
	p.used.WorkUnits += b.WorkUnits
	return true
}
