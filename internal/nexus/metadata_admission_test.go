package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

type metadataReader struct {
	r       io.Reader
	read    int
	observe func()
}

func (r *metadataReader) Read(p []byte) (int, error) {
	r.observe()
	n, err := r.r.Read(p)
	r.read += n
	return n, err
}

func TestAdmittedLabMetadata(t *testing.T) {
	for _, name := range []string{"complete", "empty", "path-limit", "entry-limit", "file-limit", "total-limit", "directory-fields", "empty-digest", "trailing", "truncated", "admission", "cancelled", "cancel-during"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			entries := []ContentEntry{
				{PlannedEntry{Entry{"dir", true}, 0}, [32]byte{}},
				{PlannedEntry{Entry{"dir/file", false}, 3}, sha256.Sum256([]byte("abc"))},
				{PlannedEntry{Entry{"empty", false}, 0}, sha256.Sum256(nil)},
			}
			budget := RestoreBudget{Entries: 3, TotalBytes: 3, FileBytes: 3}
			paths := 16
			switch name {
			case "empty":
				entries, budget, paths = nil, RestoreBudget{}, 0
			case "path-limit":
				paths--
			case "entry-limit":
				budget.Entries--
			case "file-limit":
				budget.FileBytes--
			case "total-limit":
				budget.TotalBytes--
			case "directory-fields":
				entries[0].Digest[0] = 1
			case "empty-digest":
				entries[2].Digest = [32]byte{}
			case "cancelled":
				cancel()
			}
			wire := contentFixture(entries)
			if name == "trailing" {
				wire = append(wire, 0)
			} else if name == "truncated" {
				wire = wire[:len(wire)-1]
			}
			cost := resource.Budget{MemoryBytes: 8 + 43*uint64(budget.Entries) + uint64(paths), WorkUnits: 1 + uint64(budget.Entries)}
			limit := cost
			if name == "admission" {
				limit.MemoryBytes--
			}
			pool := resource.NewBudgetPool(1, limit)
			r := &metadataReader{r: bytes.NewReader(wire), observe: func() {
				if n, used := pool.Snapshot(); n != 1 || used != cost {
					t.Fatal("reservation missing", n, used)
				}
				if name == "cancel-during" {
					cancel()
				}
			}}
			got, err := InspectLabContentMetadata(ctx, pool, r, budget, paths)
			if n, used := pool.Snapshot(); n != 0 || used != (resource.Budget{}) {
				t.Fatal("reservation leaked", n, used)
			}
			if name == "complete" || name == "empty" {
				want := LabMetadataSummary{Entries: 3, Files: 2, Directories: 1, LogicalBytes: 3}
				if name == "empty" {
					want = LabMetadataSummary{}
				}
				if err != nil || got != want {
					t.Fatal(got, err)
				}
			} else if err == nil || got != (LabMetadataSummary{}) {
				t.Fatal("invalid metadata accepted", got, err)
			}
			switch name {
			case "admission", "cancelled":
				if r.read != 0 {
					t.Fatal("premature read")
				}
			case "entry-limit":
				if r.read != 8 {
					t.Fatal("header limit not enforced", r.read)
				}
			case "file-limit", "total-limit":
				if r.read != 8+43+3+43 {
					t.Fatal("logical limit not enforced before path read", r.read)
				}
			case "directory-fields":
				if r.read != 8+43 {
					t.Fatal("invalid directory fields read path", r.read)
				}
			}
		})
	}
}

func FuzzAdmittedLabMetadata(f *testing.F) {
	f.Add(contentFixture(nil))
	f.Add(contentFixture([]ContentEntry{{PlannedEntry{Entry{"file", false}, 3}, sha256.Sum256([]byte("abc"))}}))
	f.Add([]byte("NMX2"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		budget := RestoreBudget{Entries: 16, TotalBytes: 1024, FileBytes: 1024}
		pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: 8 + 43*16 + 1024, WorkUnits: 17})
		got, err := InspectLabContentMetadata(context.Background(), pool, bytes.NewReader(data), budget, 1024)
		if n, used := pool.Snapshot(); n != 0 || used != (resource.Budget{}) {
			t.Fatal("reservation leaked")
		}
		if err != nil {
			if got != (LabMetadataSummary{}) {
				t.Fatal("partial output")
			}
			return
		}
		if got.Entries > budget.Entries || got.Files+got.Directories != got.Entries || got.LogicalBytes > budget.TotalBytes {
			t.Fatal("bounds exceeded")
		}
	})
}
