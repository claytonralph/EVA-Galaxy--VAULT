package application

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestAdmittedInspection(t *testing.T) {
	for _, name := range []string{"complete", "memory-limit", "work-limit", "busy", "cancelled", "partial", "callback-error", "missing-file", "invalid-memory"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			path := filepath.Join(t.TempDir(), "fixture")
			data := []byte("public fixture")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			cost := resource.Budget{MemoryBytes: 64, WorkUnits: 32}
			limit := cost
			if name == "memory-limit" {
				limit.MemoryBytes--
			}
			if name == "work-limit" {
				limit.WorkUnits--
			}
			pool := resource.NewBudgetPool(1, limit)
			var held func()
			if name == "busy" {
				var err error
				held, err = pool.Reserve(ctx, cost)
				if err != nil {
					t.Fatal(err)
				}
				defer held()
			}
			if name == "cancelled" {
				cancel()
			}
			input := path
			if name == "missing-file" {
				input += ".missing"
			}
			memory := cost.MemoryBytes
			if name == "invalid-memory" {
				memory = 0
			}
			calls := 0
			got, err := InspectAdmittedStableFile(ctx, pool, input, 32, memory, func(r io.Reader, n int64) (int64, error) {
				calls++
				if active, used := pool.Snapshot(); active != 1 || used != cost {
					t.Fatal(active, used)
				}
				if name == "partial" {
					return n, nil
				}
				if name == "callback-error" {
					return n, errors.New("fixture")
				}
				return io.Copy(io.Discard, r)
			})
			if name == "complete" {
				if err != nil || got != int64(len(data)) || calls != 1 {
					t.Fatal(got, err, calls)
				}
			} else if err == nil || got != 0 {
				t.Fatal(got, err)
			}
			switch name {
			case "memory-limit", "work-limit", "busy", "cancelled", "missing-file", "invalid-memory":
				if calls != 0 {
					t.Fatal("premature callback")
				}
			}
			if held != nil {
				held()
			}
			if active, used := pool.Snapshot(); active != 0 || used != (resource.Budget{}) {
				t.Fatal("reservation leaked", active, used)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != string(data) {
				t.Fatal("source changed", err)
			}
		})
	}
}

// Hash only synthetic public bytes with a fixed buffer. This measures the
// wrapper and this specific callback, not the complete archive verifier.
func BenchmarkAdmittedInspection(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int64
	}{{"1MiB", 1 << 20}, {"16MiB", 16 << 20}} {
		b.Run(tc.name, func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "synthetic")
			f, err := os.Create(path)
			if err != nil {
				b.Fatal(err)
			}
			err = f.Truncate(tc.size)
			closeErr := f.Close()
			if err != nil || closeErr != nil {
				b.Fatal(err, closeErr)
			}
			pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: 64 << 10, WorkUnits: uint64(tc.size)})
			buf := make([]byte, 32<<10)
			ctx := context.Background()
			b.SetBytes(tc.size)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				n, err := InspectAdmittedStableFile(ctx, pool, path, tc.size, 64<<10, func(r io.Reader, n int64) (int64, error) { return io.CopyBuffer(sha256.New(), r, buf) })
				if err != nil || n != tc.size {
					b.Fatal(n, err)
				}
			}
		})
	}
}
