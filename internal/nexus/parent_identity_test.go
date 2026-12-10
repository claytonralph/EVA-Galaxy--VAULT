package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestLabMutableParent(t *testing.T) {
	t.Run("child-changes-preserve-identity", func(t *testing.T) {
		parent := t.TempDir()
		original, err := captureLabParentInfo(parent)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 10; i++ {
			child, err := os.MkdirTemp(parent, "child-")
			if err != nil {
				t.Fatal(err)
			}
			current, err := captureLabParentInfo(parent)
			if err != nil || !os.SameFile(original, current) {
				t.Fatal("parent identity lost", err)
			}
			if err := os.Remove(child); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("replacement-changes-identity", func(t *testing.T) {
		base := t.TempDir()
		parent := filepath.Join(base, "parent")
		if err := os.Mkdir(parent, 0700); err != nil {
			t.Fatal(err)
		}
		original, err := captureLabParentInfo(parent)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(parent, filepath.Join(base, "original")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(parent, 0700); err != nil {
			t.Fatal(err)
		}
		current, err := captureLabParentInfo(parent)
		if err != nil || os.SameFile(original, current) {
			t.Fatal("replacement not distinguished", err)
		}
	})
	for _, sameTarget := range []bool{false, true} {
		name := "concurrent-distinct-stages"
		if sameTarget {
			name = "concurrent-same-target"
		}
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			data := []byte("public fixture")
			entry := ContentEntry{PlannedEntry: PlannedEntry{Entry: Entry{Path: "fixture"}, Bytes: uint64(len(data))}, Digest: sha256.Sum256(data)}
			metadata := contentFixture([]ContentEntry{entry})
			budget := RestoreBudget{Entries: 1, TotalBytes: uint64(len(data)), FileBytes: uint64(len(data))}
			const workers = 8
			var wg sync.WaitGroup
			results := make(chan bool, workers)
			start := make(chan struct{})
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if sameTarget {
						r, err := PublishLabTree(context.Background(), parent, "restored", bytes.NewReader(metadata), bytes.NewReader(data), budget)
						if r.Residue != "" || (err == nil) != r.Published {
							t.Error(r, err)
						}
						results <- r.Published
					} else {
						r, err := StageLabRestore(context.Background(), parent, bytes.NewReader(metadata), bytes.NewReader(data), budget)
						if err != nil || r.Residue != "" || r.Directory == "" {
							t.Error(r, err)
						}
						results <- err == nil
					}
				}()
			}
			close(start)
			wg.Wait()
			close(results)
			count := 0
			for success := range results {
				if success {
					count++
				}
			}
			want := workers
			if sameTarget {
				want = 1
			}
			list, err := os.ReadDir(parent)
			if err != nil || len(list) != want || count != want {
				t.Fatal(count, list, err)
			}
			for _, dir := range list {
				got, err := os.ReadFile(filepath.Join(parent, dir.Name(), "fixture"))
				if err != nil || !bytes.Equal(got, data) {
					t.Fatal(err, got)
				}
			}
		})
	}
}
