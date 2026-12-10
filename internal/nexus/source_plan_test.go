package nexus

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestLabSourcePlan(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "folder"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "folder", "a.txt")
	if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	budget := RestoreBudget{Entries: 4, TotalBytes: 3, FileBytes: 3}
	selection := []Entry{{Path: "folder", Directory: true}, {Path: "folder/a.txt"}}
	t.Run("explicit selection and independent result", func(t *testing.T) {
		p, err := PlanLabSources(ctx, root, selection, budget)
		if err != nil {
			t.Fatal(err)
		}
		entries := p.Entries()
		if len(entries) != 2 || entries[1].Bytes != 3 {
			t.Fatal(entries)
		}
		entries[1].Path = "changed"
		if p.Entries()[1].Path != "folder/a.txt" {
			t.Fatal("aliased result")
		}
		if err := p.Recheck(ctx); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "abc" {
			t.Fatal("source changed", err)
		}
	})
	t.Run("directory does not discover children", func(t *testing.T) {
		p, err := PlanLabSources(ctx, root, selection[:1], budget)
		if err != nil || len(p.Entries()) != 1 {
			t.Fatal(err)
		}
	})
	t.Run("reject traversal and missing parent", func(t *testing.T) {
		for _, s := range [][]Entry{{{Path: "../outside"}}, selection[1:]} {
			if _, err := PlanLabSources(ctx, root, s, budget); err == nil {
				t.Fatal(s)
			}
		}
	})
	t.Run("reject wrong type", func(t *testing.T) {
		if _, err := PlanLabSources(ctx, root, []Entry{{Path: "folder"}}, budget); err == nil {
			t.Fatal("directory treated as file")
		}
	})
	t.Run("reject budget", func(t *testing.T) {
		for _, b := range []RestoreBudget{{1, 3, 3}, {4, 2, 3}, {4, 3, 2}} {
			if _, err := PlanLabSources(ctx, root, selection, b); err == nil {
				t.Fatal(b)
			}
		}
	})
	t.Run("cancel", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := PlanLabSources(c, root, selection, budget); err == nil {
			t.Fatal("cancelled plan")
		}
	})
	t.Run("reject symlink", func(t *testing.T) {
		if err := os.Symlink(path, filepath.Join(root, "link")); err != nil {
			t.Skip(err)
		}
		if _, err := PlanLabSources(ctx, root, []Entry{{Path: "link"}}, budget); err == nil {
			t.Fatal("symlink accepted")
		}
	})
	t.Run("detect changed file", func(t *testing.T) {
		p, err := PlanLabSources(ctx, root, selection, budget)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("longer"), 0600); err != nil {
			t.Fatal(err)
		}
		if p.Recheck(ctx) == nil {
			t.Fatal("change not detected")
		}
	})
}
