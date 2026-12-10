// Package resource provides process-local accounting for bounded lab operations.
package resource

import (
	"context"
	"errors"
	"sync"
)

var ErrAdmission = errors.New("operation resource admission rejected")

// Limits counts active operations and their aggregate declared byte budgets.
// Bytes is an accounting ceiling, not a measured memory or disk allocation.
type Limits struct {
	Operations uint32
	Bytes      uint64
}

// Admission must not be copied after first use. All participants must share
// the same instance and reserve before reading or allocating operation data.
type Admission struct {
	mu       sync.Mutex
	capacity Limits
	used     Limits
}

func NewAdmission(capacity Limits) *Admission {
	return &Admission{capacity: capacity}
}

// TryReserve admits one operation atomically, without waiting for capacity.
// The owner must hold the reservation until the operation and its cleanup end.
// A successful release is idempotent, including across concurrent callers.
func (a *Admission) TryReserve(ctx context.Context, bytes uint64) (func(), error) {
	if a == nil || ctx == nil || ctx.Err() != nil || bytes == 0 {
		return nil, ErrAdmission
	}
	a.mu.Lock()
	if ctx.Err() != nil || a.used.Operations >= a.capacity.Operations || bytes > a.capacity.Bytes-a.used.Bytes {
		a.mu.Unlock()
		return nil, ErrAdmission
	}
	a.used.Operations++
	a.used.Bytes += bytes
	a.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.used.Operations--
			a.used.Bytes -= bytes
		})
	}, nil
}

// Used returns a consistent snapshot of accounting, not an OS measurement.
func (a *Admission) Used() Limits {
	if a == nil {
		return Limits{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.used
}
