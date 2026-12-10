package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestAccountedLabArchive(t *testing.T) {
	for _, name := range []string{"complete", "rejected", "cancelled", "disk-limit", "residue"} {
		t.Run(name, func(t *testing.T) {
			if name == "residue" && runtime.GOOS == "windows" {
				t.Skip("parent rename with an open staged file is not qualified on Windows")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root, base := t.TempDir(), t.TempDir()
			parent := filepath.Join(base, "parent")
			if err := os.Mkdir(parent, 0700); err != nil {
				t.Fatal(err)
			}
			input := filepath.Join(root, "fixture")
			if err := os.WriteFile(input, []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(parent, "archive.lab")
			budget := LabArchiveBudget{Source: RestoreBudget{Entries: 1, TotalBytes: 3, FileBytes: 3}, OutputBytes: 32}
			cost := resource.Budget{MemoryBytes: 64, DiskBytes: 64, WorkUnits: 35}
			limit := cost
			if name == "disk-limit" {
				limit.DiskBytes--
			}
			pool := resource.NewBudgetPool(1, limit)
			inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 35})
			calls := 0
			result, reconcile, err := RunAccountedLabArchive(ctx, pool, inner, LabLifecycleCosts{64, 64}, root, []Entry{{Path: "fixture"}}, dest, budget, func(_ context.Context, _ []ContentEntry, p []byte) ([]byte, error) {
				calls++
				if n, b, r := pool.LifecycleSnapshot(); n != 1 || b != cost || r != 0 {
					t.Fatal(n, b, r)
				}
				if string(p) != "abc" {
					t.Fatal("source")
				}
				return []byte("public fixture"), nil
			}, func(_ context.Context, r io.Reader) error {
				got, e := io.ReadAll(r)
				if e != nil || string(got) != "public fixture" {
					t.Fatal(e, got)
				}
				if name == "cancelled" {
					cancel()
				}
				if name == "rejected" {
					return errors.New("fixture")
				}
				if name == "residue" {
					if e := os.Rename(parent, filepath.Join(base, "moved")); e != nil {
						t.Fatal(e)
					}
					if e := os.Mkdir(parent, 0700); e != nil {
						t.Fatal(e)
					}
				}
				return nil
			})
			if name == "complete" {
				if err != nil || !result.Published || reconcile != nil {
					t.Fatal(result, err)
				}
			} else if err == nil || result.Published {
				t.Fatal(result, err)
			}
			if name == "disk-limit" && calls != 0 {
				t.Fatal("premature build")
			}
			want := uint64(0)
			if name == "residue" {
				want = 64
				if result.Residue == "" || reconcile == nil {
					t.Fatal("missing residue evidence")
				}
			} else if reconcile != nil || result.Residue != "" {
				t.Fatal("unexpected residue")
			}
			if n, b, r := pool.LifecycleSnapshot(); n != 0 || b != (resource.Budget{}) || r != want {
				t.Fatal(n, b, r)
			}
			if name == "residue" {
				// Synthetic private fixture: locate the actual moved staging object.
				moved := filepath.Join(base, "moved")
				entries, e := os.ReadDir(moved)
				if e != nil || len(entries) != 1 {
					t.Fatal(entries, e)
				}
				if e := os.Remove(filepath.Join(moved, entries[0].Name())); e != nil {
					t.Fatal(e)
				}
				if e := reconcile(); e != nil {
					t.Fatal(e)
				}
			}
			if n, b, r := pool.LifecycleSnapshot(); n != 0 || b != (resource.Budget{}) || r != 0 {
				t.Fatal(n, b, r)
			}
			if inner.Used() != (resource.Limits{}) {
				t.Fatal("inner reservation leaked")
			}
			if data, e := os.ReadFile(input); e != nil || string(data) != "abc" {
				t.Fatal(data, e)
			}
		})
	}
}

func TestAccountedLabRestore(t *testing.T) {
	for _, name := range []string{"complete", "retained", "insufficient-disk", "cancelled", "panic"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			parent := t.TempDir()
			cost := resource.Budget{MemoryBytes: 64, DiskBytes: 64, WorkUnits: 35}
			pool := resource.NewBudgetPool(1, cost)
			inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 35})
			costs := LabLifecycleCosts{64, 64}
			if name == "insufficient-disk" {
				costs.DiskBytes = 2
			}
			if name == "cancelled" {
				cancel()
			}
			calls := 0
			if name == "panic" {
				func() {
					defer func() {
						if recover() != "fixture panic" {
							t.Error("panic not propagated")
						}
					}()
					_, _, _ = RunAccountedLabRestore(ctx, pool, inner, costs, bytes.NewReader([]byte("public fixture")), LabRestoreOperationBudget{InputBytes: 32, Restore: RestoreBudget{Entries: 1, TotalBytes: 3, FileBytes: 3}}, parent, "restored", func(context.Context, io.Reader, RestoreBudget, string, string) (LabTreePublication, error) {
						panic("fixture panic")
					})
				}()
				if a, b, d := pool.LifecycleSnapshot(); a != 0 || b != (resource.Budget{}) || d != 64 {
					t.Fatal(a, b, d)
				}
				if inner.Used() != (resource.Limits{}) {
					t.Fatal("inner reservation leaked")
				}
				return
			}
			result, reconcile, err := RunAccountedLabRestore(ctx, pool, inner, costs, bytes.NewReader([]byte("public fixture")), LabRestoreOperationBudget{InputBytes: 32, Restore: RestoreBudget{Entries: 1, TotalBytes: 3, FileBytes: 3}}, parent, "restored", func(c context.Context, r io.Reader, budget RestoreBudget, p, n string) (LabTreePublication, error) {
				calls++
				if a, b, d := pool.LifecycleSnapshot(); a != 1 || b != cost || d != 0 {
					t.Fatal(a, b, d)
				}
				if wire, e := io.ReadAll(r); e != nil || string(wire) != "public fixture" {
					t.Fatal(wire, e)
				}
				if name == "retained" {
					return LabTreePublication{Residue: filepath.Join(p, "synthetic-residue")}, errors.New("fixture cleanup failure")
				}
				data := []byte("abc")
				entry := ContentEntry{PlannedEntry: PlannedEntry{Entry: Entry{Path: "fixture"}, Bytes: 3}, Digest: sha256.Sum256(data)}
				return PublishLabTree(c, p, n, bytes.NewReader(contentFixture([]ContentEntry{entry})), bytes.NewReader(data), budget)
			})
			if name == "complete" {
				if err != nil || !result.Published || calls != 1 || reconcile != nil {
					t.Fatal(result, err, calls)
				}
				if data, e := os.ReadFile(filepath.Join(result.Directory, "fixture")); e != nil || string(data) != "abc" {
					t.Fatal(data, e)
				}
			} else if err == nil || result.Published {
				t.Fatal(result, err)
			}
			if name == "retained" {
				if reconcile == nil || result.Residue == "" {
					t.Fatal(result)
				}
				if _, _, d := pool.LifecycleSnapshot(); d != 64 {
					t.Fatal(d)
				}
				if e := reconcile(); e != nil {
					t.Fatal(e)
				}
			} else if reconcile != nil {
				t.Fatal("unexpected reconcile")
			}
			if (name == "insufficient-disk" || name == "cancelled") && calls != 0 {
				t.Fatal("premature callback")
			}
			if a, b, d := pool.LifecycleSnapshot(); a != 0 || b != (resource.Budget{}) || d != 0 {
				t.Fatal(a, b, d)
			}
		})
	}
}
