package nexus

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestLabTreePublication(t *testing.T) {
	ctx := context.Background()
	meta := contentFixture(stageFixture())
	budget := RestoreBudget{5, 7, 4}
	for _, tc := range []struct {
		name, dest, content string
		ok                  bool
	}{
		{"complete", "restored", "abcdefg", true},
		{"late-mismatch", "restored", "abcdefX", false},
		{"extra-content", "restored", "abcdefgh", false},
		{"short-content", "restored", "abcdef", false},
		{"nested-target", "nested/target", "abcdefg", false},
		{"reserved-stage", ".EVA-TREE-private", "abcdefg", false},
		{"empty-target", "", "abcdefg", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			r, e := PublishLabTree(ctx, parent, tc.dest, bytes.NewReader(meta), strings.NewReader(tc.content), budget)
			if (e == nil) != tc.ok || r.Published != tc.ok || r.Residue != "" {
				t.Fatal(r, e)
			}
			list, e := os.ReadDir(parent)
			if e != nil {
				t.Fatal(e)
			}
			if tc.ok {
				if len(list) != 1 || r.Directory != filepath.Join(parent, tc.dest) {
					t.Fatal(r, list)
				}
				b, e := os.ReadFile(filepath.Join(r.Directory, "dir", "a"))
				if e != nil || string(b) != "abc" {
					t.Fatal(string(b), e)
				}
			} else if len(list) != 0 || r.Directory != "" {
				t.Fatal(r, list)
			}
		})
	}
	for _, directory := range []bool{false, true} {
		name := "occupied-file"
		if directory {
			name = "occupied-directory"
		}
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "restored")
			if directory {
				if e := os.Mkdir(dest, 0700); e != nil {
					t.Fatal(e)
				}
			} else {
				if e := os.WriteFile(dest, []byte("keep"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			never := stageReaderFunc(func([]byte) (int, error) { t.Fatal("unexpected read"); return 0, io.EOF })
			r, e := PublishLabTree(ctx, parent, "restored", never, never, budget)
			if e == nil || r != (LabTreePublication{}) {
				t.Fatal(r, e)
			}
			info, e := os.Lstat(dest)
			if e != nil || info.IsDir() != directory {
				t.Fatal(info, e)
			}
			if !directory {
				b, e := os.ReadFile(dest)
				if e != nil || string(b) != "keep" {
					t.Fatal(string(b), e)
				}
			}
		})
	}
	t.Run("cancel", func(t *testing.T) {
		parent := t.TempDir()
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		r, e := PublishLabTree(c, parent, "restored", bytes.NewReader(meta), stageReaderFunc(func(p []byte) (int, error) { cancel(); return copy(p, "abc"), nil }), budget)
		if e == nil || r != (LabTreePublication{}) {
			t.Fatal(r, e)
		}
		list, e := os.ReadDir(parent)
		if e != nil || len(list) != 0 {
			t.Fatal(list, e)
		}
	})
	t.Run("concurrent-same-target", func(t *testing.T) {
		parent := t.TempDir()
		var wg sync.WaitGroup
		results := make(chan LabTreePublication, 4)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, e := PublishLabTree(ctx, parent, "restored", bytes.NewReader(meta), strings.NewReader("abcdefg"), budget)
				if (e == nil) != r.Published || r.Residue != "" {
					t.Error(r, e)
				}
				results <- r
			}()
		}
		wg.Wait()
		close(results)
		count := 0
		for r := range results {
			if r.Published {
				count++
			}
		}
		list, e := os.ReadDir(parent)
		if e != nil || count != 1 || len(list) != 1 {
			t.Fatal(count, list, e)
		}
	})
}
