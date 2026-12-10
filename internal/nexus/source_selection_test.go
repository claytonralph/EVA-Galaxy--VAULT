package nexus

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLabSourceSelection(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"a", "a/empty", "a/sub", "other"} {
		if err := os.Mkdir(filepath.Join(root, filepath.FromSlash(d)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{"a/z": "abc", "a/sub/x": "", "other/y": "not selected"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	budget := RestoreBudget{Entries: 10, TotalBytes: 3, FileBytes: 3}
	selectA := []Entry{{Path: "a", Directory: true}}
	t.Run("bounded directory expansion and manifest", func(t *testing.T) {
		p, err := PlanLabSelection(ctx, root, selectA, budget)
		if err != nil {
			t.Fatal(err)
		}
		entries, err := p.LabContentManifest(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Path)
			if e.Directory && e.Digest != ([32]byte{}) {
				t.Fatal(e)
			}
		}
		if !reflect.DeepEqual(names, []string{"a", "a/empty", "a/sub", "a/sub/x", "a/z"}) || entries[3].Digest != sha256.Sum256(nil) || entries[4].Digest != sha256.Sum256([]byte("abc")) {
			t.Fatal(entries)
		}
		b, err := os.ReadFile(filepath.Join(root, "a", "z"))
		if err != nil || string(b) != "abc" {
			t.Fatal("original changed", err)
		}
	})
	t.Run("nested file excludes siblings", func(t *testing.T) {
		p, err := PlanLabSelection(ctx, root, []Entry{{Path: "a/sub/x"}}, budget)
		if err != nil || len(p.Entries()) != 3 || p.Entries()[2].Path != "a/sub/x" {
			t.Fatal(err)
		}
	})
	t.Run("overlapping selection canonical order", func(t *testing.T) {
		p, err := PlanLabSelection(ctx, root, []Entry{{Path: "a/z"}, {Path: "a", Directory: true}}, budget)
		q, err2 := PlanLabSelection(ctx, root, []Entry{{Path: "a", Directory: true}, {Path: "a/z"}}, budget)
		if err != nil || err2 != nil || !reflect.DeepEqual(p.Entries(), q.Entries()) || len(p.Entries()) != 5 {
			t.Fatal(err, err2)
		}
	})
	t.Run("invalid selections rejected", func(t *testing.T) {
		for _, s := range [][]Entry{{{Path: "../other"}}, {{Path: "a/z", Directory: true}}, {{Path: "a/z"}, {Path: "a/z"}}, {{Path: "a/Z"}, {Path: "a/z"}}} {
			if _, err := PlanLabSelection(ctx, root, s, budget); err == nil {
				t.Fatal(s)
			}
		}
	})
	t.Run("bounds applied during discovery", func(t *testing.T) {
		for _, b := range []RestoreBudget{{4, 3, 3}, {10, 2, 3}, {10, 3, 2}} {
			if _, err := PlanLabSelection(ctx, root, selectA, b); err == nil {
				t.Fatal(b)
			}
		}
	})
	t.Run("cancel selection and manifest", func(t *testing.T) {
		p, err := PlanLabSelection(ctx, root, selectA, budget)
		if err != nil {
			t.Fatal(err)
		}
		c, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := PlanLabSelection(c, root, selectA, budget); err == nil {
			t.Fatal("selection")
		}
		if entries, err := p.LabContentManifest(c); err == nil || entries != nil {
			t.Fatal("manifest")
		}
	})
	t.Run("symlink inside selection rejected", func(t *testing.T) {
		link := filepath.Join(root, "a", "link")
		if err := os.Symlink(filepath.Join(root, "other"), link); err != nil {
			t.Skip(err)
		}
		defer os.Remove(link)
		if _, err := PlanLabSelection(ctx, root, selectA, budget); err == nil {
			t.Fatal("link accepted")
		}
	})
	t.Run("changed source rejected without partial manifest", func(t *testing.T) {
		p, err := PlanLabSelection(ctx, root, selectA, budget)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "a", "z"), []byte("longer"), 0600); err != nil {
			t.Fatal(err)
		}
		if entries, err := p.LabContentManifest(ctx); err == nil || entries != nil {
			t.Fatal("changed source accepted")
		}
	})
}
