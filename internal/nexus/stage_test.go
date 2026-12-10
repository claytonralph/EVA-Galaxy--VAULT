package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type stageReaderFunc func([]byte) (int, error)

func (f stageReaderFunc) Read(p []byte) (int, error) { return f(p) }

func stageFixture() []ContentEntry {
	return []ContentEntry{
		{PlannedEntry{Entry{"dir/a", false}, 3}, sha256.Sum256([]byte("abc"))},
		{PlannedEntry{Entry{"dir", true}, 0}, [32]byte{}},
		{PlannedEntry{Entry{"dir/empty", false}, 0}, sha256.Sum256(nil)},
		{PlannedEntry{Entry{"root.txt", false}, 4}, sha256.Sum256([]byte("defg"))},
		{PlannedEntry{Entry{"dir/sub", true}, 0}, [32]byte{}},
	}
}
func TestStageLabRestore(t *testing.T) {
	ctx := context.Background()
	entries := stageFixture()
	budget := RestoreBudget{5, 7, 4}
	for _, tc := range []struct {
		name   string
		source io.Reader
		ok     bool
	}{
		{"complete", strings.NewReader("abcdefg"), true},
		{"segmented", io.MultiReader(strings.NewReader("a"), strings.NewReader("bcde"), strings.NewReader("fg")), true},
		{"short", strings.NewReader("abcdef"), false},
		{"extra", strings.NewReader("abcdefgh"), false},
		{"late-digest-mismatch", strings.NewReader("abcdefX"), false},
		{"no-progress", stageReaderFunc(func([]byte) (int, error) { return 0, nil }), false},
		{"read-error", stageReaderFunc(func([]byte) (int, error) { return 0, errors.New("fixture error") }), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			sentinel := filepath.Join(parent, "existing.txt")
			if err := os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			r, err := StageLabRestore(ctx, parent, bytes.NewReader(contentFixture(entries)), tc.source, budget)
			if (err == nil) != tc.ok || (r.Directory != "") != tc.ok || r.Residue != "" {
				t.Fatal(r, err)
			}
			if tc.ok {
				for name, want := range map[string]string{"dir/a": "abc", "dir/empty": "", "root.txt": "defg"} {
					b, err := os.ReadFile(filepath.Join(r.Directory, filepath.FromSlash(name)))
					if err != nil || string(b) != want {
						t.Fatal(name, err)
					}
				}
				if info, err := os.Stat(filepath.Join(r.Directory, "dir", "sub")); err != nil || !info.IsDir() {
					t.Fatal("directory", err)
				}
				if err := os.RemoveAll(r.Directory); err != nil {
					t.Fatal(err)
				}
			}
			if b, err := os.ReadFile(sentinel); err != nil || string(b) != "keep" {
				t.Fatal("sentinel changed", err)
			}
			if list, err := os.ReadDir(parent); err != nil || len(list) != 1 {
				t.Fatal("unexpected residue", err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		meta   []byte
		budget RestoreBudget
	}{
		{"malformed-metadata", []byte("invalid"), budget},
		{"entry-budget", contentFixture(entries), RestoreBudget{4, 7, 4}},
		{"total-budget", contentFixture(entries), RestoreBudget{5, 6, 4}},
		{"file-budget", contentFixture(entries), RestoreBudget{5, 7, 3}},
		{"hard-byte-cap", contentFixture([]ContentEntry{{PlannedEntry{Entry{"large", false}, MaxLabStageBytes + 1}, sha256.Sum256([]byte("x"))}}), RestoreBudget{1, MaxLabStageBytes + 1, MaxLabStageBytes + 1}},
		{"hard-entry-cap", []byte{'N', 'M', 'X', '2', 0, 0, 16, 1}, RestoreBudget{MaxLabStageEntries + 1, 7, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			source := stageReaderFunc(func([]byte) (int, error) { t.Fatal("payload read before admission"); return 0, io.EOF })
			r, err := StageLabRestore(ctx, parent, bytes.NewReader(tc.meta), source, tc.budget)
			if err == nil || r != (LabStaging{}) {
				t.Fatal(r, err)
			}
			if list, err := os.ReadDir(parent); err != nil || len(list) != 0 {
				t.Fatal("staged invalid metadata", err)
			}
		})
	}
	t.Run("cancel-during-content", func(t *testing.T) {
		parent := t.TempDir()
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		r, err := StageLabRestore(c, parent, bytes.NewReader(contentFixture(entries)), stageReaderFunc(func(p []byte) (int, error) { cancel(); return copy(p, "abc"), nil }), budget)
		if err == nil || r != (LabStaging{}) {
			t.Fatal(r, err)
		}
		if list, err := os.ReadDir(parent); err != nil || len(list) != 0 {
			t.Fatal("residue", err)
		}
	})
	t.Run("empty-archive", func(t *testing.T) {
		r, err := StageLabRestore(ctx, t.TempDir(), bytes.NewReader(contentFixture(nil)), strings.NewReader(""), RestoreBudget{})
		if err != nil || r.Directory == "" {
			t.Fatal(r, err)
		}
		if list, err := os.ReadDir(r.Directory); err != nil || len(list) != 0 {
			t.Fatal("empty", err)
		}
	})
	t.Run("concurrent-distinct-stages", func(t *testing.T) {
		parent := t.TempDir()
		var wg sync.WaitGroup
		results := make(chan LabStaging, 4)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := StageLabRestore(ctx, parent, bytes.NewReader(contentFixture(entries)), strings.NewReader("abcdefg"), budget)
				if err != nil {
					t.Error(err)
				}
				results <- r
			}()
		}
		wg.Wait()
		close(results)
		seen := map[string]bool{}
		for r := range results {
			if r.Directory == "" || seen[r.Directory] || r.Residue != "" {
				t.Fatal(r)
			}
			seen[r.Directory] = true
		}
		if list, err := os.ReadDir(parent); err != nil || len(list) != 4 {
			t.Fatal("distinct stages", err)
		}
	})
}
