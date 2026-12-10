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

func TestLabArchiveOperation(t *testing.T) {
	for _, name := range []string{"complete", "admission", "inside-source", "existing", "build-failure", "verify-failure", "cancelled", "output-limit", "changed-source", "nested-reservation"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root := t.TempDir()
			parent := t.TempDir()
			path := filepath.Join(root, "file")
			dest := filepath.Join(parent, "archive.lab")
			if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			budget := LabArchiveBudget{Source: RestoreBudget{Entries: 1, TotalBytes: 3, FileBytes: 3}, OutputBytes: 32}
			pool := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 35})
			if name == "admission" {
				pool = resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 34})
			}
			if name == "inside-source" {
				dest = filepath.Join(root, "archive.lab")
			}
			if name == "existing" {
				if err := os.WriteFile(dest, []byte("preserve"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if name == "cancelled" {
				cancel()
			}
			builds, verifies := 0, 0
			wire := []byte("public synthetic output")
			result, err := RunLabArchiveOperation(ctx, pool, root, []Entry{{Path: "file"}}, dest, budget, func(c context.Context, e []ContentEntry, p []byte) ([]byte, error) {
				builds++
				if pool.Used() != (resource.Limits{Operations: 1, Bytes: 35}) || len(e) != 1 || e[0].Path != "file" || !bytes.Equal(p, []byte("abc")) {
					t.Fatal("incorrect input or reservation")
				}
				switch name {
				case "build-failure":
					return nil, errors.New("fixture rejection")
				case "output-limit":
					return make([]byte, 33), nil
				case "changed-source":
					if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
						t.Fatal(err)
					}
				case "nested-reservation":
					if release, err := pool.TryReserve(c, 1); err == nil {
						release()
						t.Fatal("reservation bypass")
					}
				}
				return bytes.Clone(wire), nil
			}, func(_ context.Context, r io.Reader) error {
				verifies++
				if pool.Used() != (resource.Limits{Operations: 1, Bytes: 35}) {
					t.Fatal("reservation absent")
				}
				if _, err := os.Lstat(dest); !os.IsNotExist(err) {
					t.Fatal("early output")
				}
				got, err := io.ReadAll(r)
				if err != nil || !bytes.Equal(got, wire) {
					t.Fatal(err, got)
				}
				if name == "verify-failure" {
					return errors.New("fixture rejected")
				}
				return nil
			})
			if pool.Used() != (resource.Limits{}) || result.Residue != "" {
				t.Fatal("cleanup", result)
			}
			ok := name == "complete" || name == "nested-reservation"
			if ok {
				if err != nil || !result.Published || builds != 1 || verifies != 1 {
					t.Fatal(result, err, builds, verifies)
				}
				got, err := os.ReadFile(dest)
				if err != nil || !bytes.Equal(got, wire) {
					t.Fatal(err, got)
				}
			} else {
				if err == nil || result.Published {
					t.Fatal("unexpected publication", result, err)
				}
				if name == "existing" {
					got, err := os.ReadFile(dest)
					if err != nil || string(got) != "preserve" {
						t.Fatal(err, got)
					}
				} else if _, err := os.Lstat(dest); !os.IsNotExist(err) {
					t.Fatal("unexpected destination", err)
				}
				if name == "admission" || name == "inside-source" || name == "existing" || name == "cancelled" {
					if builds != 0 || verifies != 0 {
						t.Fatal("early callback")
					}
				}
			}
			if name != "changed-source" {
				got, err := os.ReadFile(path)
				if err != nil || string(got) != "abc" {
					t.Fatal("source changed", err)
				}
			}
			list, err := os.ReadDir(parent)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range list {
				if e.Name() != "archive.lab" {
					t.Fatal("stage residue", e.Name())
				}
			}
		})
	}
}
