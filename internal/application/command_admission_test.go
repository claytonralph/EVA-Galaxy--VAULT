package application

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestAdmittedCommandParity(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "fixture")
	if err := os.WriteFile(path, []byte("public fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	const memory = 1 << 20
	ctx := context.Background()
	pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: memory, WorkUnits: nexus.MaxLabStageBytes})
	legacy := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: nexus.MaxLabStageBytes})
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"capabilities", []string{"capabilities"}},
		{"release-status", []string{"release-status"}},
		{"plan", []string{"plan-sources", root, "file:fixture"}},
		{"missing", []string{"plan-sources", root, "file:missing"}},
		{"invalid-kind", []string{"plan-sources", root, "other:fixture"}},
		{"empty", nil},
		{"create-disabled", []string{"create"}},
		{"restore-disabled", []string{"restore"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a, b, ea, eb bytes.Buffer
			ha, ca := RunReadOnlyCommand(ctx, legacy, tc.args, &a, &ea)
			hb, cb := RunAdmittedReadOnlyCommand(ctx, pool, memory, tc.args, &b, &eb)
			if ha != hb || ca != cb || a.String() != b.String() || ea.String() != eb.String() {
				t.Fatal(ha, ca, a.String(), ea.String(), hb, cb, b.String(), eb.String())
			}
			if n, used := pool.Snapshot(); n != 0 || used != (resource.Budget{}) {
				t.Fatal(n, used)
			}
		})
	}
	t.Run("shared-inspection", func(t *testing.T) {
		args := []string{"plan-sources", root, "file:fixture"}
		_, err := InspectAdmittedStableFile(ctx, pool, path, 32, memory, func(r io.Reader, _ int64) (int64, error) {
			var out, errOut bytes.Buffer
			handled, code := RunAdmittedReadOnlyCommand(ctx, pool, memory, args, &out, &errOut)
			if !handled || code != 1 || out.Len() != 0 || errOut.Len() == 0 {
				t.Fatal(handled, code, out.String(), errOut.String())
			}
			return io.Copy(io.Discard, r)
		})
		if err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		if handled, code := RunAdmittedReadOnlyCommand(ctx, pool, memory, args, &out, &errOut); !handled || code != 0 || errOut.Len() != 0 {
			t.Fatal(handled, code, errOut.String())
		}
	})
	if data, err := os.ReadFile(path); err != nil || string(data) != "public fixture" {
		t.Fatal("source changed", err)
	}
}
