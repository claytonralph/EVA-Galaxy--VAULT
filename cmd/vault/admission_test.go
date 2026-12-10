package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/seal"
)

func TestSharedCLIAdmission(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "fixture.qlc1")
	wire, pin := cliInspectionFixture(t)
	if err := os.WriteFile(path, wire, 0600); err != nil {
		t.Fatal(err)
	}
	commands := [][]string{
		{"plan-sources", root, "file:fixture.qlc1"},
		{"inspect-quantum", path, pin},
	}
	capacity := 2 * uint64(seal.MaxLabQuantumContainerBytes)
	release, err := readOnlyBudget.Reserve(ctx, resource.Budget{MemoryBytes: capacity, WorkUnits: capacity})
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, args := range commands {
		t.Run("occupied-"+args[0], func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(ctx, args, &out, &errOut); code != 1 || out.Len() != 0 || errOut.Len() == 0 {
				t.Fatal(code, out.String(), errOut.String())
			}
		})
	}
	release()
	for _, args := range commands {
		t.Run("available-"+args[0], func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(ctx, args, &out, &errOut); code != 0 || out.Len() == 0 || errOut.Len() != 0 {
				t.Fatal(code, out.String(), errOut.String())
			}
			if n, used := readOnlyBudget.Snapshot(); n != 0 || used != (resource.Budget{}) {
				t.Fatal(n, used)
			}
		})
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, wire) {
		t.Fatal("source changed", err)
	}
}
