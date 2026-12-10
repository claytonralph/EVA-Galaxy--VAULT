package nexus

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestPublishLabSingleFile(t *testing.T) {
	ctx := context.Background()
	entry := ContentEntry{PlannedEntry{Entry{"document.txt", false}, 3}, sha256.Sum256([]byte("abc"))}
	budget := RestoreBudget{1, 3, 3}
	for _, tc := range []struct {
		name, data string
		modify     func(*ContentEntry)
		limit      RestoreBudget
		ok         bool
	}{
		{"complete", "abc", nil, budget, true},
		{"empty", "", func(e *ContentEntry) { e.Bytes = 0; e.Digest = sha256.Sum256(nil) }, budget, true},
		{"short", "ab", nil, budget, false},
		{"long", "abcd", nil, budget, false},
		{"digest", "abX", nil, budget, false},
		{"budget", "abc", nil, RestoreBudget{1, 2, 2}, false},
		{"nested", "abc", func(e *ContentEntry) { e.Path = "dir/file" }, budget, false},
		{"directory", "abc", func(e *ContentEntry) { e.Directory = true }, budget, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			x := entry
			if tc.modify != nil {
				tc.modify(&x)
			}
			r, err := PublishLabSingleFile(ctx, dir, strings.NewReader(tc.data), x, tc.limit)
			if r.Published != tc.ok || (err == nil) != tc.ok || r.Residue != "" {
				t.Fatalf("result %+v %v", r, err)
			}
			files, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if tc.ok {
				if len(files) != 1 {
					t.Fatal("unexpected entries")
				}
				b, err := os.ReadFile(filepath.Join(dir, x.Path))
				if err != nil || string(b) != tc.data {
					t.Fatal("content", err)
				}
			} else if len(files) != 0 {
				t.Fatal("failure left files")
			}
		})
	}
	t.Run("existing-file", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, entry.Path)
		if err := os.WriteFile(p, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
		r, err := PublishLabSingleFile(ctx, dir, strings.NewReader("abc"), entry, budget)
		b, readErr := os.ReadFile(p)
		files, listErr := os.ReadDir(dir)
		if r.Published || err == nil || readErr != nil || string(b) != "original" || listErr != nil || len(files) != 1 {
			t.Fatal("existing file changed")
		}
	})
	t.Run("existing-directory", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, entry.Path)
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		r, err := PublishLabSingleFile(ctx, dir, strings.NewReader("abc"), entry, budget)
		info, statErr := os.Stat(p)
		if r.Published || err == nil || statErr != nil || !info.IsDir() {
			t.Fatal("directory changed")
		}
	})
	t.Run("cancel", func(t *testing.T) {
		dir := t.TempDir()
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		r, err := PublishLabSingleFile(c, dir, labReadFunc(func(p []byte) (int, error) { cancel(); return copy(p, "abc"), io.EOF }), entry, budget)
		files, listErr := os.ReadDir(dir)
		if r.Published || err == nil || listErr != nil || len(files) != 0 {
			t.Fatal("cancelled publication")
		}
	})
	t.Run("concurrent-exclusive", func(t *testing.T) {
		dir := t.TempDir()
		var wg sync.WaitGroup
		results := make(chan LabPublication, 8)
		for i := 0; i < cap(results); i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, _ := PublishLabSingleFile(ctx, dir, strings.NewReader("abc"), entry, budget)
				results <- r
			}()
		}
		wg.Wait()
		close(results)
		wins := 0
		for r := range results {
			if r.Published {
				wins++
			}
			if r.Residue != "" {
				t.Fatal("residue")
			}
		}
		files, err := os.ReadDir(dir)
		if wins != 1 || err != nil || len(files) != 1 {
			t.Fatal("exclusive publication", wins, err)
		}
	})
}
