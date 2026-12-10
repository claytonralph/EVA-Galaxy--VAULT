package resource

import (
	"context"
	"math"
	"sync"
	"testing"
)

func TestBudgetPool(t *testing.T) {
	ctx := context.Background()
	limit := Budget{10, 20, 30}
	for _, tc := range []struct {
		name string
		cost Budget
	}{
		{"memory", Budget{11, 1, 1}},
		{"disk", Budget{1, 21, 1}},
		{"work", Budget{1, 1, 31}},
		{"zero", Budget{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewBudgetPool(2, limit)
			if release, err := p.Reserve(ctx, tc.cost); err == nil || release != nil {
				t.Fatal("invalid reservation")
			}
			if n, used := p.Snapshot(); n != 0 || used != (Budget{}) {
				t.Fatal(n, used)
			}
		})
	}
	t.Run("exact-capacity-and-reuse", func(t *testing.T) {
		p := NewBudgetPool(2, limit)
		release, err := p.Reserve(ctx, limit)
		if err != nil {
			t.Fatal(err)
		}
		if n, b := p.Snapshot(); n != 1 || b != limit {
			t.Fatal(n, b)
		}
		if r, err := p.Reserve(ctx, Budget{1, 0, 0}); err == nil || r != nil {
			t.Fatal("excess accepted")
		}
		release()
		release()
		r, err := p.Reserve(ctx, limit)
		if err != nil {
			t.Fatal(err)
		}
		r()
		if n, b := p.Snapshot(); n != 0 || b != (Budget{}) {
			t.Fatal(n, b)
		}
	})
	t.Run("atomic-rejection", func(t *testing.T) {
		p := NewBudgetPool(3, limit)
		cost := Budget{5, 10, 15}
		r, err := p.Reserve(ctx, cost)
		if err != nil {
			t.Fatal(err)
		}
		defer r()
		if release, err := p.Reserve(ctx, Budget{1, 11, 1}); err == nil || release != nil {
			t.Fatal("excess accepted")
		}
		if n, b := p.Snapshot(); n != 1 || b != cost {
			t.Fatal(n, b)
		}
	})
	t.Run("operation-limit", func(t *testing.T) {
		p := NewBudgetPool(1, limit)
		r, err := p.Reserve(ctx, Budget{1, 0, 0})
		if err != nil {
			t.Fatal(err)
		}
		defer r()
		if r2, err := p.Reserve(ctx, Budget{0, 1, 0}); err == nil || r2 != nil {
			t.Fatal("excess accepted")
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		p := NewBudgetPool(1, limit)
		c, cancel := context.WithCancel(ctx)
		cancel()
		if r, err := p.Reserve(c, limit); err == nil || r != nil {
			t.Fatal("cancelled accepted")
		}
	})
	t.Run("nil-and-zero-capacity", func(t *testing.T) {
		for _, p := range []*BudgetPool{nil, NewBudgetPool(0, limit), NewBudgetPool(1, Budget{})} {
			if r, err := p.Reserve(ctx, limit); err == nil || r != nil {
				t.Fatal("invalid pool accepted")
			}
		}
	})
	t.Run("overflow", func(t *testing.T) {
		max := Budget{math.MaxUint64, math.MaxUint64, math.MaxUint64}
		p := NewBudgetPool(2, max)
		r, err := p.Reserve(ctx, max)
		if err != nil {
			t.Fatal(err)
		}
		defer r()
		for _, b := range []Budget{{1, 0, 0}, {0, 1, 0}, {0, 0, 1}} {
			if r2, err := p.Reserve(ctx, b); err == nil || r2 != nil {
				t.Fatal("overflow accepted")
			}
		}
	})
	t.Run("concurrent-admission-and-release", func(t *testing.T) {
		p := NewBudgetPool(4, Budget{8, 12, 16})
		var wg sync.WaitGroup
		start := make(chan struct{})
		results := make(chan func(), 32)
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				r, err := p.Reserve(ctx, Budget{2, 3, 4})
				if err == nil {
					results <- r
				}
			}()
		}
		close(start)
		wg.Wait()
		close(results)
		if n, b := p.Snapshot(); n != 4 || b != (Budget{8, 12, 16}) {
			t.Fatal(n, b)
		}
		for r := range results {
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func(release func()) { defer wg.Done(); release() }(r)
			}
		}
		wg.Wait()
		if n, b := p.Snapshot(); n != 0 || b != (Budget{}) {
			t.Fatal(n, b)
		}
	})
}
