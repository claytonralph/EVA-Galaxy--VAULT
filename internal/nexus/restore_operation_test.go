package nexus

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

type restoreFixtureReader struct {
	r     io.Reader
	reads int
}

func (r *restoreFixtureReader) Read(p []byte) (int, error) { r.reads++; return r.r.Read(p) }

type restoreFixtureFunc func([]byte) (int, error)

func (f restoreFixtureFunc) Read(p []byte) (int, error) { return f(p) }

func TestLabRestoreOperation(t *testing.T) {
	for _, name := range []string{"complete", "exact-limit", "oversize", "empty", "admission", "occupied", "bad-name", "cancelled", "read-error", "restore-error", "late-destination", "cancel-during-read"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			parent := t.TempDir()
			dest := filepath.Join(parent, "restored")
			target := "restored"
			wire := []byte("synthetic ciphertext")
			budget := LabRestoreOperationBudget{InputBytes: 32, Restore: RestoreBudget{Entries: 1, TotalBytes: 3, FileBytes: 3}}
			switch name {
			case "exact-limit":
				budget.InputBytes = int64(len(wire))
			case "oversize":
				budget.InputBytes = 2
			case "empty":
				wire = nil
			case "bad-name":
				target = "../restored"
			case "cancelled":
				cancel()
			}
			pool := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(budget.InputBytes) + 3})
			if name == "admission" {
				pool = resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 1})
			}
			if name == "occupied" {
				if err := os.WriteFile(dest, []byte("preserve"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var input io.Reader = bytes.NewReader(wire)
			switch name {
			case "read-error":
				input = restoreFixtureFunc(func([]byte) (int, error) { return 0, errors.New("fixture") })
			case "late-destination":
				input = io.MultiReader(bytes.NewReader(wire), restoreFixtureFunc(func([]byte) (int, error) {
					if err := os.WriteFile(dest, []byte("preserve"), 0600); err != nil {
						return 0, err
					}
					return 0, io.EOF
				}))
			case "cancel-during-read":
				input = restoreFixtureFunc(func(p []byte) (int, error) { cancel(); return copy(p, wire), nil })
			}
			reader := &restoreFixtureReader{r: input}
			calls := 0
			result, err := RunLabRestoreOperation(ctx, pool, reader, budget, parent, target, func(c context.Context, r io.Reader, b RestoreBudget, p, n string) (LabTreePublication, error) {
				calls++
				if pool.Used() != (resource.Limits{Operations: 1, Bytes: uint64(budget.InputBytes) + 3}) || b != budget.Restore || p != parent || n != target {
					t.Fatal("wrong admission")
				}
				got, err := io.ReadAll(r)
				if err != nil || !bytes.Equal(got, wire) {
					t.Fatal(err)
				}
				if name == "restore-error" {
					return LabTreePublication{}, errors.New("fixture rejection")
				}
				return LabTreePublication{Published: true, Directory: dest}, nil
			})
			if pool.Used() != (resource.Limits{}) {
				t.Fatal("reservation leaked")
			}
			ok := name == "complete" || name == "exact-limit"
			if ok {
				if err != nil || !result.Published || calls != 1 {
					t.Fatal(result, err, calls)
				}
			} else if err == nil || result.Published {
				t.Fatal(result, err)
			}
			if name == "admission" || name == "occupied" || name == "bad-name" || name == "cancelled" {
				if reader.reads != 0 || calls != 0 {
					t.Fatal("premature read")
				}
			}
			if name == "oversize" || name == "empty" || name == "read-error" || name == "late-destination" || name == "cancel-during-read" {
				if calls != 0 {
					t.Fatal("premature restore")
				}
			}
			if name == "occupied" || name == "late-destination" {
				got, e := os.ReadFile(dest)
				if e != nil || string(got) != "preserve" {
					t.Fatal(e)
				}
			}
		})
	}
}
