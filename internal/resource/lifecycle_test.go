package resource

import (
	"context"
	"math"
	"sync"
	"testing"
)

func TestLifecycleAccounting(t *testing.T) {
	ctx := context.Background()
	cost := Budget{MemoryBytes: 4, DiskBytes: 8, WorkUnits: 12}
	for _, name := range []string{"clean", "retained", "early-reconcile", "cancelled", "zero-disk", "concurrent", "overflow"} {
		t.Run(name, func(t *testing.T) {
			limit := cost
			if name == "overflow" {
				limit.DiskBytes = math.MaxUint64
			}
			p := NewBudgetPool(2, limit)
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			b := limit
			if name == "cancelled" {
				cancel()
			}
			if name == "zero-disk" {
				b.DiskBytes = 0
			}
			finish, reconcile, err := p.ReserveLifecycle(c, b)
			if name == "cancelled" || name == "zero-disk" {
				if err == nil || finish != nil || reconcile != nil {
					t.Fatal("invalid admission")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if n, used, retained := p.LifecycleSnapshot(); n != 1 || used != b || retained != 0 {
				t.Fatal(n, used, retained)
			}
			if name == "early-reconcile" && reconcile() == nil {
				t.Fatal("premature reconciliation")
			}
			keep := name != "clean"
			if name == "concurrent" {
				var wg sync.WaitGroup
				for i := 0; i < 32; i++ {
					wg.Add(1)
					go func() { defer wg.Done(); finish(true) }()
				}
				wg.Wait()
			} else {
				finish(keep)
			}
			finish(!keep)
			want := uint64(0)
			if keep {
				want = b.DiskBytes
			}
			if n, used, retained := p.LifecycleSnapshot(); n != 0 || used != (Budget{}) || retained != want {
				t.Fatal(n, used, retained)
			}
			if keep {
				if r, e := p.Reserve(ctx, Budget{DiskBytes: 1}); e == nil {
					r()
					t.Fatal("retained disk bypassed")
				}
				if f, _, e := p.ReserveLifecycle(ctx, Budget{DiskBytes: 1}); e == nil {
					f(false)
					t.Fatal("retained lifecycle disk bypassed")
				}
				// Retained disk does not consume memory or concurrency slots.
				r, e := p.Reserve(ctx, Budget{MemoryBytes: limit.MemoryBytes, WorkUnits: limit.WorkUnits})
				if e != nil {
					t.Fatal(e)
				}
				r()
			}
			var wg sync.WaitGroup
			for i := 0; i < 16; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if e := reconcile(); e != nil {
						t.Error(e)
					}
				}()
			}
			wg.Wait()
			if n, used, retained := p.LifecycleSnapshot(); n != 0 || used != (Budget{}) || retained != 0 {
				t.Fatal(n, used, retained)
			}
			r, e := p.Reserve(ctx, limit)
			if e != nil {
				t.Fatal(e)
			}
			r()
		})
	}
}
