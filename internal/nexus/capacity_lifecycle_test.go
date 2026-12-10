package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/space"
)

func TestStagingCapacity(t *testing.T) {
	for _, name := range []string{"archive", "restore", "overflow", "cancelled", "busy", "retained", "pool-rejected", "panic", "insufficient-space", "existing", "verify-rejected", "late-cancel", "restore-no-read"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root, parent := t.TempDir(), t.TempDir()
			input := filepath.Join(root, "fixture")
			if err := os.WriteFile(input, []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			costs := LabLifecycleCosts{MemoryBytes: 64, DiskBytes: 64}
			limit := resource.Budget{MemoryBytes: 64, DiskBytes: 64, WorkUnits: 35}
			if name == "pool-rejected" {
				limit.DiskBytes--
			}
			pool := resource.NewBudgetPool(1, limit)
			inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 35})
			margin := uint64(0)
			if name == "overflow" {
				margin = math.MaxUint64
			}
			if name == "insufficient-space" || name == "restore-no-read" {
				margin = math.MaxUint64 - costs.DiskBytes
			}
			s := NewStagingCapacity(pool, inner, margin)
			if name == "cancelled" {
				cancel()
			}
			ab := LabArchiveBudget{Source: RestoreBudget{Entries: 1, TotalBytes: 3, FileBytes: 3}, OutputBytes: 32}
			rb := LabRestoreOperationBudget{InputBytes: 32, Restore: ab.Source}
			calls := 0
			dest := filepath.Join(parent, "archive.lab")
			if name == "existing" {
				if err := os.WriteFile(dest, []byte("original output"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			build := func(_ context.Context, _ []ContentEntry, p []byte) ([]byte, error) {
				calls++
				if string(p) != "abc" {
					t.Fatal("wrong source")
				}
				if name == "busy" {
					_, _, err := s.Restore(ctx, costs, bytes.NewReader([]byte("fixture")), rb, parent, "nested", nil)
					if !errors.Is(err, space.ErrBusy) {
						t.Fatal(err)
					}
				}
				return []byte("public fixture"), nil
			}
			verify := func(_ context.Context, r io.Reader) error {
				p, err := io.ReadAll(r)
				if name == "verify-rejected" {
					return errors.New("fixture rejection")
				}
				if name == "late-cancel" {
					cancel()
				}
				if err != nil || string(p) != "public fixture" {
					return errors.New("fixture")
				}
				return nil
			}
			restore := func(c context.Context, r io.Reader, b RestoreBudget, p, n string) (LabTreePublication, error) {
				calls++
				if name == "panic" {
					panic("fixture")
				}
				if name == "retained" {
					return LabTreePublication{Residue: filepath.Join(p, "synthetic")}, errors.New("fixture cleanup failure")
				}
				data := []byte("abc")
				entry := ContentEntry{PlannedEntry: PlannedEntry{Entry: Entry{Path: "fixture"}, Bytes: 3}, Digest: sha256.Sum256(data)}
				return PublishLabTree(c, p, n, bytes.NewReader(contentFixture([]ContentEntry{entry})), bytes.NewReader(data), b)
			}
			switch name {
			case "restore-no-read":
				out, reconcile, err := s.Restore(ctx, costs, neverRead{t}, rb, parent, "restored", restore)
				if !errors.Is(err, space.ErrCapacity) || out.Published || reconcile != nil || calls != 0 {
					t.Fatal(out, err, calls)
				}
			case "restore", "retained":
				out, reconcile, err := s.Restore(ctx, costs, bytes.NewReader([]byte("public fixture")), rb, parent, "restored", restore)
				if name == "restore" {
					if err != nil || !out.Published || reconcile != nil {
						t.Fatal(out, err)
					}
					if got, e := os.ReadFile(filepath.Join(out.Directory, "fixture")); e != nil || string(got) != "abc" {
						t.Fatal(got, e)
					}
				} else {
					if err == nil || out.Published || reconcile == nil {
						t.Fatal(out, err)
					}
					if _, _, d := pool.LifecycleSnapshot(); d != 64 {
						t.Fatal(d)
					}
					_, _, e := s.Archive(ctx, costs, root, []Entry{{Path: "fixture"}}, filepath.Join(parent, "archive.lab"), ab, build, verify)
					if !errors.Is(e, resource.ErrAdmission) {
						t.Fatal(e)
					}
					if e := reconcile(); e != nil {
						t.Fatal(e)
					}
				}
			case "panic":
				func() {
					defer func() {
						if recover() != "fixture" {
							t.Error("panic not propagated")
						}
					}()
					s.Restore(ctx, costs, bytes.NewReader([]byte("public fixture")), rb, parent, "restored", restore)
				}()
				if _, _, d := pool.LifecycleSnapshot(); d != 64 {
					t.Fatal(d)
				}
				_, _, e := s.Archive(ctx, costs, root, []Entry{{Path: "fixture"}}, filepath.Join(parent, "archive.lab"), ab, build, verify)
				if !errors.Is(e, resource.ErrAdmission) {
					t.Fatal(e)
				}
			default:
				out, reconcile, err := s.Archive(ctx, costs, root, []Entry{{Path: "fixture"}}, filepath.Join(parent, "archive.lab"), ab, build, verify)
				if name == "archive" || name == "busy" {
					if err != nil || !out.Published || reconcile != nil || calls != 1 {
						t.Fatal(out, err, calls)
					}
				} else {
					expectedCalls := 0
					if name == "verify-rejected" || name == "late-cancel" {
						expectedCalls = 1
					}
					if err == nil || out.Published || reconcile != nil || calls != expectedCalls {
						t.Fatal(out, err, calls)
					}
					if name == "insufficient-space" && !errors.Is(err, space.ErrCapacity) {
						t.Fatal(err)
					}
					if name == "existing" {
						if got, e := os.ReadFile(dest); e != nil || string(got) != "original output" {
							t.Fatal(got, e)
						}
					} else if _, e := os.Lstat(dest); !os.IsNotExist(e) {
						t.Fatal("unexpected publication", e)
					}
					if name == "overflow" && !errors.Is(err, space.ErrDemand) {
						t.Fatal(err)
					}
				}
			}
			n, b, d := pool.LifecycleSnapshot()
			want := uint64(0)
			if name == "panic" {
				want = 64
			}
			if n != 0 || b != (resource.Budget{}) || d != want || inner.Used() != (resource.Limits{}) {
				t.Fatal(n, b, d)
			}
			if got, e := os.ReadFile(input); e != nil || string(got) != "abc" {
				t.Fatal(got, e)
			}
		})
	}
}

// Used only to assert no input is consumed when capacity admission fails.
type neverRead struct{ t *testing.T }

func (r neverRead) Read([]byte) (int, error) { r.t.Fatal("unexpected input read"); return 0, io.EOF }
