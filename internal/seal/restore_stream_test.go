package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// A trusted test fixture changes the snapshot on the second rewind, or checks
// that the initial authentication pass has not created a plaintext tree.
type rewindFixture struct {
	*bytes.Reader
	rewinds int
	second  []byte
	observe func()
}

func (r *rewindFixture) Seek(n int64, w int) (int64, error) {
	if n == 0 && w == io.SeekStart {
		r.rewinds++
		if r.rewinds == 2 && r.second != nil {
			r.Reader = bytes.NewReader(r.second)
		}
	}
	return r.Reader.Seek(n, w)
}
func (r *rewindFixture) Read(p []byte) (int, error) {
	if r.rewinds == 1 && r.observe != nil {
		r.observe()
	}
	return r.Reader.Read(p)
}

func TestStreamingRestoration(t *testing.T) {
	ctx := context.Background()
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	pin := sha256.Sum256(pk)
	keys := make([]byte, 64)
	if _, err = rand.Read(keys); err != nil {
		t.Fatal(err)
	}
	defer clear(keys)
	payload := bytes.Repeat([]byte("public fixture"), 90000)
	entry := nexus.ContentEntry{PlannedEntry: nexus.PlannedEntry{Entry: nexus.Entry{Path: "sample"}, Bytes: uint64(len(payload))}, Digest: sha256.Sum256(payload)}
	b := nexus.RestoreBudget{Entries: 1, TotalBytes: entry.Bytes, FileBytes: entry.Bytes}
	wire, err := BuildLabCapsule(ctx, bytes.NewReader(payload), []nexus.ContentEntry{entry}, b, keys[:32], keys[32:], pk, func(p []byte) ([]byte, error) { return sk.SignDeterministic(p, &mldsa.Options{Context: labContext}) })
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(wire)
	damaged[len(damaged)-1] ^= 1
	for _, name := range []string{"complete", "truncated", "trailing", "wrong-pin", "wrong-key", "bad-terminal", "changed-replay", "existing", "cancelled", "budget", "snapshot-limit", "disk-limit", "work-limit", "pending"} {
		t.Run(name, func(t *testing.T) {
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			parent := t.TempDir()
			input := wire
			trust := pin
			dataKey := keys[:32]
			budget := b
			switch name {
			case "truncated":
				input = wire[:len(wire)-1]
			case "trailing":
				input = append(bytes.Clone(wire), 0)
			case "bad-terminal":
				input = damaged
			case "wrong-pin":
				trust[0] ^= 1
			case "wrong-key":
				dataKey = make([]byte, 32)
			case "cancelled":
				cancel()
			case "budget":
				budget.TotalBytes--
			case "existing":
				if err := os.WriteFile(filepath.Join(parent, "restored"), []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if name == "changed-replay" || name == "complete" {
				r := &rewindFixture{Reader: bytes.NewReader(input), observe: func() {
					list, e := os.ReadDir(parent)
					if e != nil || len(list) != 0 {
						t.Fatal("plaintext staging before authentication", list, e)
					}
				}}
				if name == "changed-replay" {
					r.second = damaged
				}
				res, e := RestoreLabCapsuleSeekable(c, r, dataKey, keys[32:], &trust, budget, parent, "restored")
				if name == "complete" {
					if e != nil || !res.Published {
						t.Fatal(res, e)
					}
					got, e := os.ReadFile(filepath.Join(res.Directory, "sample"))
					if e != nil || !bytes.Equal(got, payload) {
						t.Fatal(e)
					}
				} else {
					if e == nil || res.Published || res.Residue != "" {
						t.Fatal(res, e)
					}
					list, e := os.ReadDir(parent)
					if e != nil || len(list) != 0 {
						t.Fatal(list, e)
					}
				}
				return
			}
			cap := int64(len(input))
			if name == "snapshot-limit" {
				cap--
			}
			costs := nexus.LabLifecycleCosts{MemoryBytes: 16 << 20, DiskBytes: uint64(cap) + budget.TotalBytes + 1<<20}
			if name == "disk-limit" {
				costs.DiskBytes = 1
			}
			work := 3*uint64(cap) + budget.TotalBytes
			if name == "work-limit" {
				work--
			}
			pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: 16 << 20, DiskBytes: costs.DiskBytes, WorkUnits: work})
			inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(cap) + budget.TotalBytes})
			j, e := resource.OpenLifecycleJournal(filepath.Join(t.TempDir(), "journal"))
			if e != nil {
				t.Fatal(e)
			}
			defer j.Close()
			if name == "pending" {
				if e := j.Begin(resource.JournalID{2}, 1); e != nil {
					t.Fatal(e)
				}
			}
			s := nexus.NewJournaledStaging(nexus.NewStagingCapacity(pool, inner, 0), j)
			res, clearCharge, e := s.RestoreStreamWithScratch(c, resource.JournalID{1}, costs, bytes.NewReader(input), nexus.LabRestoreOperationBudget{InputBytes: cap, Restore: budget}, parent, "restored", func(c context.Context, r io.ReadSeeker, b nexus.RestoreBudget, p, n string) (nexus.LabTreePublication, error) {
				return RestoreLabCapsuleSeekable(c, r, dataKey, keys[32:], &trust, b, p, n)
			})
			if e == nil || res.Tree.Published || res.Tree.Residue != "" || res.ScratchResidue != "" || clearCharge != nil {
				t.Fatal(res, e)
			}
			list, e := os.ReadDir(parent)
			if e != nil {
				t.Fatal(e)
			}
			if name == "existing" {
				v, e := os.ReadFile(filepath.Join(parent, "restored"))
				if e != nil || string(v) != "keep" || len(list) != 1 {
					t.Fatal(e, list)
				}
			} else if len(list) != 0 {
				t.Fatal(list)
			}
			if n, b, d := pool.LifecycleSnapshot(); n != 0 || b != (resource.Budget{}) || d != 0 || inner.Used() != (resource.Limits{}) {
				t.Fatal(n, b, d)
			}
			snap, e := j.Snapshot()
			if e != nil {
				t.Fatal(e)
			}
			if name == "pending" {
				if snap.Pending != 1 || snap.DiskBytes != 1 {
					t.Fatal(snap)
				}
			} else if snap.Pending+snap.Retained != 0 || snap.DiskBytes != 0 {
				t.Fatal(snap)
			}
		})
	}
}
