package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestJournaledStaging(t *testing.T) {
	for _, name := range []string{"archive", "restore", "rejected", "pending-restart", "retained-restart", "panic", "busy", "journal-closed", "reconcile"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			root, parent := t.TempDir(), t.TempDir()
			path := filepath.Join(t.TempDir(), "journal")
			if err := os.WriteFile(filepath.Join(root, "fixture"), []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			j, err := resource.OpenLifecycleJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = j.Close() }()
			pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: 64, DiskBytes: 64, WorkUnits: 35})
			inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 35})
			s := NewJournaledStaging(NewStagingCapacity(pool, inner, 0), j)
			id := resource.JournalID{1}
			costs := LabLifecycleCosts{64, 64}
			ab := LabArchiveBudget{Source: RestoreBudget{Entries: 1, TotalBytes: 3, FileBytes: 3}, OutputBytes: 32}
			rb := LabRestoreOperationBudget{InputBytes: 32, Restore: ab.Source}
			dest := filepath.Join(parent, "archive.lab")
			calls := 0
			if name == "pending-restart" || name == "retained-restart" {
				if err = j.Begin(resource.JournalID{2}, 64); err != nil {
					t.Fatal(err)
				}
				if name == "retained-restart" {
					if err = j.Finish(resource.JournalID{2}, false); err != nil {
						t.Fatal(err)
					}
				}
				if err = j.Close(); err != nil {
					t.Fatal(err)
				}
				j, err = resource.OpenLifecycleJournal(path)
				if err != nil {
					t.Fatal(err)
				}
				s = NewJournaledStaging(NewStagingCapacity(pool, inner, 0), j)
			}
			if name == "journal-closed" {
				if err = j.Close(); err != nil {
					t.Fatal(err)
				}
			}
			build := func(_ context.Context, _ []ContentEntry, p []byte) ([]byte, error) {
				calls++
				if string(p) != "abc" {
					t.Fatal("wrong source")
				}
				if name == "busy" {
					_, _, err := s.Restore(ctx, resource.JournalID{2}, costs, bytes.NewReader(nil), rb, parent, "nested", nil)
					if !errors.Is(err, resource.ErrAdmission) {
						t.Fatal(err)
					}
				}
				return []byte("public fixture"), nil
			}
			verify := func(_ context.Context, r io.Reader) error {
				p, err := io.ReadAll(r)
				if err != nil || string(p) != "public fixture" || name == "rejected" {
					return errors.New("fixture")
				}
				return nil
			}
			restore := func(c context.Context, r io.Reader, b RestoreBudget, p, n string) (LabTreePublication, error) {
				calls++
				if name == "panic" {
					panic("fixture")
				}
				if name == "reconcile" {
					return LabTreePublication{Residue: filepath.Join(p, "synthetic")}, errors.New("fixture")
				}
				data := []byte("abc")
				e := ContentEntry{PlannedEntry: PlannedEntry{Entry: Entry{Path: "fixture"}, Bytes: 3}, Digest: sha256.Sum256(data)}
				return PublishLabTree(c, p, n, bytes.NewReader(contentFixture([]ContentEntry{e})), bytes.NewReader(data), b)
			}
			if name == "panic" {
				func() {
					defer func() {
						if recover() != "fixture" {
							t.Error("panic not propagated")
						}
					}()
					_, _, _ = s.Restore(ctx, id, costs, bytes.NewReader([]byte("fixture")), rb, parent, "restored", restore)
				}()
				snap, err := j.Snapshot()
				if err != nil || snap.Pending != 1 || snap.DiskBytes != 64 {
					t.Fatal(snap, err)
				}
				return
			}
			if name == "restore" || name == "reconcile" {
				res, clear, err := s.Restore(ctx, id, costs, bytes.NewReader([]byte("fixture")), rb, parent, "restored", restore)
				if name == "restore" {
					if err != nil || !res.Published || clear != nil {
						t.Fatal(res, err)
					}
				} else {
					if err == nil || clear == nil || res.Residue == "" {
						t.Fatal(res, err)
					}
					snap, e := j.Snapshot()
					if e != nil || snap.Retained != 1 || snap.DiskBytes != 64 {
						t.Fatal(snap, e)
					}
					if e = clear(); e != nil {
						t.Fatal(e)
					}
				}
			} else {
				res, clear, err := s.Archive(ctx, id, costs, root, []Entry{{Path: "fixture"}}, dest, ab, build, verify)
				if name == "archive" || name == "busy" {
					if err != nil || !res.Published || clear != nil {
						t.Fatal(res, err)
					}
				} else {
					if err == nil || res.Published || clear != nil {
						t.Fatal(res, err)
					}
					if name != "rejected" && calls != 0 {
						t.Fatal("premature callback")
					}
				}
			}
			if name == "journal-closed" {
				return
			}
			snap, err := j.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			if name == "pending-restart" || name == "retained-restart" {
				if snap.DiskBytes != 64 || snap.Pending+snap.Retained != 1 {
					t.Fatal(snap)
				}
			} else if snap.DiskBytes != 0 || snap.Pending+snap.Retained != 0 {
				t.Fatal(snap)
			}
			if got, err := os.ReadFile(filepath.Join(root, "fixture")); err != nil || string(got) != "abc" {
				t.Fatal("source changed", err)
			}
		})
	}
}
