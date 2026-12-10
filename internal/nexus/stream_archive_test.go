package nexus

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// Only public synthetic bytes are used; the builder and verifier are fixtures,
// not cryptographic implementations or evidence of credential security.
func TestJournaledStreamArchive(t *testing.T) {
	for _, name := range []string{"complete", "exact-limit", "missing-consume", "double-consume", "ignored-source-error", "ignored-output-error", "builder-error", "partial-verifier", "verify-error", "late-cancel", "existing", "pending", "busy", "source-changed", "panic-builder", "panic-verifier", "empty-output", "disk-admission"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root, parent := t.TempDir(), t.TempDir()
			input := filepath.Join(root, "fixture")
			dest := filepath.Join(parent, "archive.lab")
			data := bytes.Repeat([]byte("public fixture"), 5000)
			if err := os.WriteFile(input, data, 0600); err != nil {
				t.Fatal(err)
			}
			limit := int64(32)
			if name == "exact-limit" {
				limit = 14
			}
			budget := LabArchiveBudget{Source: RestoreBudget{Entries: 1, TotalBytes: uint64(len(data)), FileBytes: uint64(len(data))}, OutputBytes: limit}
			cost := LabLifecycleCosts{MemoryBytes: 1 << 20, DiskBytes: 64}
			if name == "disk-admission" {
				cost.DiskBytes = 1
			}
			pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: 1 << 20, DiskBytes: 64, WorkUnits: uint64(len(data)) + uint64(limit)})
			inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(len(data)) + uint64(limit)})
			j, e := resource.OpenLifecycleJournal(filepath.Join(t.TempDir(), "journal"))
			if e != nil {
				t.Fatal(e)
			}
			defer j.Close()
			s := NewJournaledStaging(NewStagingCapacity(pool, inner, 0), j)
			if name == "existing" {
				if e = os.WriteFile(dest, []byte("original"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if name == "pending" {
				if e = j.Begin(resource.JournalID{2}, 64); e != nil {
					t.Fatal(e)
				}
			}
			builds, verifies := 0, 0
			build := func(c context.Context, es []ContentEntry, consume func(io.Writer) error, dst io.Writer) error {
				builds++
				if len(es) != 1 || es[0].Bytes != uint64(len(data)) {
					t.Fatal("manifest")
				}
				if _, e := os.Lstat(dest); !os.IsNotExist(e) {
					t.Fatal("early output")
				}
				if name == "panic-builder" {
					panic("synthetic panic")
				}
				if name == "busy" {
					if _, _, e := s.ArchiveStream(c, resource.JournalID{3}, cost, root, []Entry{{Path: "fixture"}}, dest, budget, nil, nil); !errors.Is(e, resource.ErrAdmission) {
						t.Fatal(e)
					}
				}
				if name == "source-changed" {
					if e := os.WriteFile(input, []byte("changed fixture"), 0600); e != nil {
						t.Fatal(e)
					}
				}
				if name == "ignored-source-error" {
					_ = consume(labWriter(func([]byte) (int, error) { return 0, errors.New("fixture sink") }))
				} else if name != "missing-consume" {
					if e := consume(io.Discard); e != nil && name != "source-changed" {
						return e
					}
				}
				if name == "double-consume" {
					_ = consume(io.Discard)
				}
				if name == "builder-error" {
					return errors.New("fixture builder")
				}
				if name == "empty-output" {
					return nil
				}
				if _, e := io.WriteString(dst, "public fixture"); e != nil {
					return e
				}
				if name == "ignored-output-error" {
					_, _ = dst.Write(make([]byte, 32))
				}
				return nil
			}
			verify := func(_ context.Context, r io.Reader) error {
				verifies++
				if _, e := os.Lstat(dest); !os.IsNotExist(e) {
					t.Fatal("early publication")
				}
				if name == "panic-verifier" {
					panic("synthetic panic")
				}
				if name == "partial-verifier" {
					return nil
				}
				b, e := io.ReadAll(r)
				if e != nil || string(b) != "public fixture" {
					t.Fatal(b, e)
				}
				if name == "late-cancel" {
					cancel()
				}
				if name == "verify-error" {
					return errors.New("fixture verifier")
				}
				return nil
			}
			var result LabOutputResult
			var clear func() error
			var err error
			panics := name == "panic-builder" || name == "panic-verifier"
			func() {
				defer func() {
					if p := recover(); p != nil {
						if !panics || p != "synthetic panic" {
							t.Fatalf("unexpected panic: %v", p)
						}
					} else if panics {
						t.Fatal("missing panic")
					}
				}()
				result, clear, err = s.ArchiveStream(ctx, resource.JournalID{1}, cost, root, []Entry{{Path: "fixture"}}, dest, budget, build, verify)
			}()
			success := name == "complete" || name == "exact-limit" || name == "busy"
			if success {
				if err != nil || !result.Published || result.Bytes != 14 || clear != nil || builds != 1 || verifies != 1 {
					t.Fatal(result, err, builds, verifies)
				}
				if got, e := os.ReadFile(dest); e != nil || string(got) != "public fixture" {
					t.Fatal(got, e)
				}
			} else if !panics && (err == nil || result.Published || clear != nil) {
				t.Fatal(result, err)
			}
			if !success {
				if name == "existing" {
					if got, e := os.ReadFile(dest); e != nil || string(got) != "original" {
						t.Fatal(got, e)
					}
				} else if _, e := os.Lstat(dest); !os.IsNotExist(e) {
					t.Fatal("unexpected destination", e)
				}
			}
			switch name {
			case "existing", "pending", "disk-admission":
				if builds != 0 {
					t.Fatal("premature builder")
				}
			}
			switch name {
			case "missing-consume", "double-consume", "ignored-source-error", "ignored-output-error", "builder-error", "source-changed", "empty-output":
				if verifies != 0 {
					t.Fatal("premature verification")
				}
			}
			if n, used, d := pool.LifecycleSnapshot(); n != 0 || used != (resource.Budget{}) || (panics && d != 64) || (!panics && d != 0) {
				t.Fatal(n, used, d)
			}
			snap, e := j.Snapshot()
			if e != nil {
				t.Fatal(e)
			}
			if panics || name == "pending" {
				if snap.Pending != 1 || snap.DiskBytes != 64 {
					t.Fatal(snap)
				}
			} else if snap.DiskBytes != 0 || snap.Pending != 0 || snap.Retained != 0 {
				t.Fatal(snap)
			}
			if inner.Used() != (resource.Limits{}) {
				t.Fatal("inner reservation leaked")
			}
			if name != "source-changed" {
				if got, e := os.ReadFile(input); e != nil || !bytes.Equal(got, data) {
					t.Fatal("source changed", e)
				}
			}
			list, e := os.ReadDir(parent)
			if e != nil {
				t.Fatal(e)
			}
			for _, v := range list {
				if v.Name() != filepath.Base(dest) {
					t.Fatal("unexpected residue", v.Name())
				}
			}
		})
	}
}

// Benchmark the complete synthetic orchestration, not encryption. A fixed
// public output is written after digesting the source; output size is constant.
func BenchmarkJournaledStreamArchive(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int64
	}{{"1MiB", 1 << 20}, {"64MiB", 64 << 20}} {
		b.Run(tc.name, func(b *testing.B) {
			ctx := context.Background()
			root, parent := b.TempDir(), b.TempDir()
			f, err := os.Create(filepath.Join(root, "fixture"))
			if err != nil {
				b.Fatal(err)
			}
			if err = f.Truncate(tc.size); err != nil {
				b.Fatal(err)
			}
			if err = f.Close(); err != nil {
				b.Fatal(err)
			}
			dest := filepath.Join(parent, "archive.lab")
			budget := LabArchiveBudget{Source: RestoreBudget{Entries: 1, TotalBytes: uint64(tc.size), FileBytes: uint64(tc.size)}, OutputBytes: 32}
			cost := LabLifecycleCosts{MemoryBytes: 1 << 20, DiskBytes: 64}
			pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: 1 << 20, DiskBytes: 64, WorkUnits: uint64(tc.size) + 32})
			inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(tc.size) + 32})
			j, err := resource.OpenLifecycleJournal(filepath.Join(b.TempDir(), "journal"))
			if err != nil {
				b.Fatal(err)
			}
			defer j.Close()
			s := NewJournaledStaging(NewStagingCapacity(pool, inner, 0), j)
			b.SetBytes(tc.size)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				if i > 0 {
					if err = os.Remove(dest); err != nil {
						b.Fatal(err)
					}
				}
				var id resource.JournalID
				binary.BigEndian.PutUint64(id[:8], uint64(i)+1)
				b.StartTimer()
				r, clear, err := s.ArchiveStream(ctx, id, cost, root, []Entry{{Path: "fixture"}}, dest, budget, func(_ context.Context, _ []ContentEntry, consume func(io.Writer) error, dst io.Writer) error {
					if err := consume(io.Discard); err != nil {
						return err
					}
					_, err := io.WriteString(dst, "public fixture")
					return err
				}, func(_ context.Context, r io.Reader) error {
					p, err := io.ReadAll(r)
					if err != nil || string(p) != "public fixture" {
						return errors.New("fixture")
					}
					return nil
				})
				if err != nil || !r.Published || clear != nil {
					b.Fatal(r, err)
				}
			}
		})
	}
}
