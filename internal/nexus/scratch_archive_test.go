package nexus

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestJournaledScratchArchive(t *testing.T) {
	for _, name := range []string{"complete", "exact-limit", "insufficient-charge", "work-limit", "overflow", "overwrite", "sparse-seek", "ignored-error", "builder-error", "verify-error", "cancel", "panic", "residue", "existing", "pending"} {
		t.Run(name, func(t *testing.T) {
			if name == "residue" && runtime.GOOS == "windows" {
				t.Skip("open-file parent rename remains unqualified on Windows")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root, base := t.TempDir(), t.TempDir()
			parent := filepath.Join(base, "parent")
			if err := os.Mkdir(parent, 0700); err != nil {
				t.Fatal(err)
			}
			input, dest := filepath.Join(root, "fixture"), filepath.Join(parent, "archive.lab")
			if err := os.WriteFile(input, []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			if name == "existing" {
				if err := os.WriteFile(dest, []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			budget := LabArchiveBudget{Source: RestoreBudget{Entries: 1, TotalBytes: 3, FileBytes: 3}, OutputBytes: 32}
			costs := LabLifecycleCosts{MemoryBytes: 64, DiskBytes: 64}
			limit := int64(32)
			if name == "exact-limit" {
				limit = 14
			}
			if name == "insufficient-charge" {
				costs.DiskBytes = 63
			}
			work := uint64(3 + 32 + limit)
			if name == "work-limit" {
				work--
			}
			pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: 64, DiskBytes: 64, WorkUnits: work})
			inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 35})
			j, err := resource.OpenLifecycleJournal(filepath.Join(t.TempDir(), "journal"))
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			s := NewJournaledStaging(NewStagingCapacity(pool, inner, 0), j)
			if name == "pending" {
				if err := j.Begin(resource.JournalID{2}, 64); err != nil {
					t.Fatal(err)
				}
			}
			builds, verifies := 0, 0
			var handle io.ReadWriteSeeker
			build := func(c context.Context, _ []ContentEntry, consume func(io.Writer) error, scratch io.ReadWriteSeeker, dst io.Writer) error {
				builds++
				handle = scratch
				if snap, e := j.Snapshot(); e != nil || snap.Pending != 1 || snap.DiskBytes != 64 {
					t.Fatal(snap, e)
				}
				if active, b, retained := pool.LifecycleSnapshot(); active != 1 || b.DiskBytes != 64 || b.WorkUnits != uint64(3+32+limit) || retained != 0 {
					t.Fatal(active, b, retained)
				}
				if err := consume(io.Discard); err != nil {
					return err
				}
				if name == "panic" {
					panic("fixture")
				}
				if name == "overflow" || name == "ignored-error" {
					_, e := scratch.Write(make([]byte, limit+1))
					if e == nil {
						t.Fatal("ceiling bypass")
					}
					if name == "overflow" {
						return e
					}
					return nil
				}
				if _, e := io.WriteString(scratch, "public fixture"); e != nil {
					return e
				}
				if name == "sparse-seek" {
					_, e := scratch.Seek(1, io.SeekEnd)
					if e == nil {
						t.Fatal("sparse seek")
					}
					return e
				}
				if n, e := scratch.Seek(0, io.SeekEnd); n != 14 || e != nil {
					t.Fatal(n, e)
				}
				if _, e := scratch.Seek(0, io.SeekStart); e != nil {
					return e
				}
				if name == "overwrite" {
					_, e := scratch.Write([]byte("x"))
					if e == nil {
						t.Fatal("overwrite")
					}
					return e
				}
				if _, e := io.Copy(dst, scratch); e != nil {
					return e
				}
				switch name {
				case "builder-error":
					return errors.New("fixture")
				case "cancel":
					cancel()
				case "residue":
					if e := os.Rename(parent, filepath.Join(base, "moved")); e != nil {
						t.Fatal(e)
					}
					if e := os.Mkdir(parent, 0700); e != nil {
						t.Fatal(e)
					}
				}
				return nil
			}
			verify := func(_ context.Context, r io.Reader) error {
				verifies++
				list, e := os.ReadDir(parent)
				if e != nil || len(list) != 1 || strings.HasPrefix(list[0].Name(), ".eva-scratch-") {
					t.Fatal(list, e)
				}
				if _, e := handle.Seek(0, io.SeekStart); e == nil {
					t.Fatal("scratch handle still usable")
				}
				got, e := io.ReadAll(r)
				if e != nil || string(got) != "public fixture" || name == "verify-error" {
					return errors.New("fixture")
				}
				return nil
			}
			var out LabScratchResult
			var clear func() error
			func() {
				defer func() {
					if p := recover(); p != nil {
						if name != "panic" || p != "fixture" {
							t.Fatal(p)
						}
					} else if name == "panic" {
						t.Fatal("missing panic")
					}
				}()
				out, clear, err = s.ArchiveStreamWithScratch(ctx, resource.JournalID{1}, costs, root, []Entry{{Path: "fixture"}}, dest, budget, limit, build, verify)
			}()
			if name == "complete" || name == "exact-limit" {
				if err != nil || !out.Output.Published || out.Output.Bytes != 14 || clear != nil || verifies != 1 {
					t.Fatal(out, err, verifies)
				}
			} else if name != "panic" && (err == nil || out.Output.Published) {
				t.Fatal(out, err)
			}
			switch name {
			case "insufficient-charge", "work-limit", "existing", "pending":
				if builds != 0 {
					t.Fatal("premature builder")
				}
			}
			if name != "complete" && name != "exact-limit" && name != "verify-error" && verifies != 0 {
				t.Fatal("premature verifier")
			}
			if name == "residue" {
				if out.ScratchResidue == "" || out.Output.Residue == "" || clear == nil {
					t.Fatal(out)
				}
				if _, _, d := pool.LifecycleSnapshot(); d != 64 {
					t.Fatal(d)
				}
				if snap, e := j.Snapshot(); e != nil || snap.Retained != 1 || snap.DiskBytes != 64 {
					t.Fatal(snap, e)
				}
				// Only this synthetic fixture owns the moved directory.
				if e := os.RemoveAll(filepath.Join(base, "moved")); e != nil {
					t.Fatal(e)
				}
				if e := clear(); e != nil {
					t.Fatal(e)
				}
			} else if out.ScratchResidue != "" || out.Output.Residue != "" || clear != nil {
				t.Fatal(out)
			}
			if handle != nil {
				if _, e := handle.Write([]byte("x")); e == nil {
					t.Fatal("closed scratch writable")
				}
			}
			if n, b, d := pool.LifecycleSnapshot(); n != 0 || b != (resource.Budget{}) || (name == "panic" && d != 64) || (name != "panic" && d != 0) {
				t.Fatal(n, b, d)
			}
			if inner.Used() != (resource.Limits{}) {
				t.Fatal("inner reservation leaked")
			}
			snap, e := j.Snapshot()
			if e != nil {
				t.Fatal(e)
			}
			if name == "pending" || name == "panic" {
				if snap.Pending != 1 || snap.DiskBytes != 64 {
					t.Fatal(snap)
				}
			} else if snap.Pending+snap.Retained != 0 || snap.DiskBytes != 0 {
				t.Fatal(snap)
			}
			if got, e := os.ReadFile(input); e != nil || string(got) != "abc" {
				t.Fatal(got, e)
			}
			list, e := os.ReadDir(parent)
			if e != nil {
				t.Fatal(e)
			}
			for _, f := range list {
				if f.Name() != filepath.Base(dest) {
					t.Fatal("unexpected residue", f.Name())
				}
			}
			if name == "existing" {
				if got, e := os.ReadFile(dest); e != nil || string(got) != "keep" {
					t.Fatal(got, e)
				}
			}
		})
	}
}
