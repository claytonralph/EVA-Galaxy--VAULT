package resource

import (
	"context"
	"math"
	"sync"
	"testing"
)

func TestAdmission(t *testing.T) {
	ctx := context.Background()
	c, cancel := context.WithCancel(ctx)
	cancel()
	for _, tc := range []struct {
		name string
		a    *Admission
		ctx  context.Context
		n    uint64
	}{
		{"nil-pool", nil, ctx, 1},
		{"nil-context", NewAdmission(Limits{1, 1}), nil, 1},
		{"cancelled", NewAdmission(Limits{1, 1}), c, 1},
		{"zero-request", NewAdmission(Limits{1, 1}), ctx, 0},
		{"zero-operations", NewAdmission(Limits{0, 1}), ctx, 1},
		{"zero-bytes", NewAdmission(Limits{1, 0}), ctx, 1},
		{"over-budget", NewAdmission(Limits{1, 1}), ctx, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if release, err := tc.a.TryReserve(tc.ctx, tc.n); release != nil || err != ErrAdmission || tc.a.Used() != (Limits{}) {
				t.Fatal(err, tc.a.Used())
			}
		})
	}
	t.Run("aggregate-byte-limit", func(t *testing.T) {
		a := NewAdmission(Limits{3, 10})
		r1, err := a.TryReserve(ctx, 6)
		if err != nil { t.Fatal(err) }
		if r, err := a.TryReserve(ctx, 5); r != nil || err != ErrAdmission { t.Fatal(err) }
		r2, err := a.TryReserve(ctx, 4)
		if err != nil || a.Used() != (Limits{2, 10}) { t.Fatal(err, a.Used()) }
		r1(); r1(); r2()
		if a.Used() != (Limits{}) { t.Fatal(a.Used()) }
	})
	t.Run("operation-limit-and-reuse", func(t *testing.T) {
		a := NewAdmission(Limits{1, 100})
		r, err := a.TryReserve(ctx, 1)
		if err != nil { t.Fatal(err) }
		if next, err := a.TryReserve(ctx, 1); next != nil || err != ErrAdmission { t.Fatal(err) }
		r()
		next, err := a.TryReserve(ctx, 100)
		if err != nil { t.Fatal(err) }
		next()
		if a.Used() != (Limits{}) { t.Fatal(a.Used()) }
	})
	t.Run("overflow-boundary", func(t *testing.T) {
		a := NewAdmission(Limits{2, math.MaxUint64})
		r, err := a.TryReserve(ctx, math.MaxUint64)
		if err != nil { t.Fatal(err) }
		if next, err := a.TryReserve(ctx, 1); next != nil || err != ErrAdmission { t.Fatal(err) }
		r()
		if a.Used() != (Limits{}) { t.Fatal(a.Used()) }
	})
	t.Run("concurrent-admission-and-release", func(t *testing.T) {
		a := NewAdmission(Limits{4, 12})
		var wg sync.WaitGroup
		results := make(chan func(), 32)
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := a.TryReserve(ctx, 3)
				if err == nil { results <- r } else if err != ErrAdmission { t.Error(err) }
			}()
		}
		wg.Wait(); close(results)
		if len(results) != 4 || a.Used() != (Limits{4, 12}) { t.Fatal(len(results), a.Used()) }
		for r := range results {
			for i := 0; i < 3; i++ {
				wg.Add(1)
				go func(release func()) { defer wg.Done(); release() }(r)
			}
		}
		wg.Wait()
		if a.Used() != (Limits{}) { t.Fatal(a.Used()) }
	})
}
