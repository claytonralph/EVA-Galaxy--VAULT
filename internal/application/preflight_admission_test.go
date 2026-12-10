package application

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestSharedReadOnlyAdmission(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "fixture")
	if err := os.WriteFile(path, []byte("public fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	selection := []nexus.Entry{{Path: "fixture"}}
	const memory = 1 << 20
	cost := resource.Budget{MemoryBytes: memory, WorkUnits: nexus.MaxLabStageBytes}
	for _, name := range []string{"complete", "memory-limit", "work-limit", "busy", "cancelled", "missing-source", "invalid-memory", "shared-inspection"} {
		t.Run(name, func(t *testing.T) {
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			limit := cost
			if name == "memory-limit" {
				limit.MemoryBytes--
			}
			if name == "work-limit" {
				limit.WorkUnits--
			}
			pool := resource.NewBudgetPool(1, limit)
			if name == "busy" {
				release, err := pool.Reserve(c, cost)
				if err != nil {
					t.Fatal(err)
				}
				defer release()
				got, err := PreflightAdmittedSources(c, pool, root, selection, memory)
				if err == nil || got != (SourceReport{}) {
					t.Fatal(got, err)
				}
				if n, used := pool.Snapshot(); n != 1 || used != cost {
					t.Fatal(n, used)
				}
				release()
			} else if name == "shared-inspection" {
				n, err := InspectAdmittedStableFile(c, pool, path, 32, memory, func(r io.Reader, _ int64) (int64, error) {
					got, err := PreflightAdmittedSources(c, pool, root, selection, memory)
					if err == nil || got != (SourceReport{}) {
						t.Fatal(got, err)
					}
					return io.Copy(io.Discard, r)
				})
				if err != nil || n != 14 {
					t.Fatal(n, err)
				}
				got, err := PreflightAdmittedSources(c, pool, root, selection, memory)
				if err != nil || got.Files != 1 || got.LogicalBytes != 14 {
					t.Fatal(got, err)
				}
			} else {
				selected := selection
				allowance := uint64(memory)
				if name == "cancelled" {
					cancel()
				}
				if name == "missing-source" {
					selected = []nexus.Entry{{Path: "missing"}}
				}
				if name == "invalid-memory" {
					allowance = 0
				}
				got, err := PreflightAdmittedSources(c, pool, root, selected, allowance)
				if name == "complete" {
					if err != nil || got != (SourceReport{Entries: 1, Files: 1, LogicalBytes: 14, ContentIntegrity: "not_checked"}) {
						t.Fatal(got, err)
					}
				} else if err == nil || got != (SourceReport{}) {
					t.Fatal(got, err)
				}
			}
			if n, used := pool.Snapshot(); n != 0 || used != (resource.Budget{}) {
				t.Fatal(n, used)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "public fixture" {
				t.Fatal("source changed", err)
			}
		})
	}
}
