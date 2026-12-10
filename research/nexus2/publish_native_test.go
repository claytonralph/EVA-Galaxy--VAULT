//go:build go1.27

package nexus2

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestNX2NativeExclusiveRename(t *testing.T) {
	if !NoReplaceAtomic {
		t.Skip("native primitive unavailable")
	}
	for _, kind := range []string{"file", "empty-directory", "nonempty-directory", "absent", "concurrent"} {
		t.Run(kind, func(t *testing.T) {
			p := t.TempDir()
			a := filepath.Join(p, "source")
			b := filepath.Join(p, "Übersicht")
			if err := os.Mkdir(a, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(a, "source.txt"), []byte("source"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "file":
				if err := os.WriteFile(b, []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "empty-directory", "nonempty-directory":
				if err := os.Mkdir(b, 0700); err != nil {
					t.Fatal(err)
				}
				if kind == "nonempty-directory" {
					if err := os.WriteFile(filepath.Join(b, "existing.txt"), []byte("existing"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if kind == "concurrent" {
				var wg sync.WaitGroup
				wg.Add(2)
				c := filepath.Join(p, "competitor")
				if err := os.Mkdir(c, 0700); err != nil {
					t.Fatal(err)
				}
				ch := make(chan error, 2)
				start := make(chan struct{})
				for _, src := range []string{a, c} {
					go func(s string) { defer wg.Done(); <-start; ch <- renameNoReplace(s, b) }(src)
				}
				close(start)
				wg.Wait()
				close(ch)
				successes := 0
				for e := range ch {
					if e == nil {
						successes++
					}
				}
				if successes != 1 {
					t.Fatalf("successes=%d", successes)
				}
				return
			}
			err := renameNoReplace(a, b)
			if kind == "absent" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err = os.Stat(filepath.Join(b, "source.txt")); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("overwrote destination")
			}
			if _, err = os.Stat(filepath.Join(a, "source.txt")); err != nil {
				t.Fatal(err)
			}
			if kind == "file" {
				v, e := os.ReadFile(b)
				if e != nil || string(v) != "existing" {
					t.Fatal("destination changed")
				}
			} else {
				v, e := os.ReadDir(b)
				if e != nil || (kind == "empty-directory" && len(v) != 0) || (kind == "nonempty-directory" && (len(v) != 1 || v[0].Name() != "existing.txt")) {
					t.Fatal("destination changed")
				}
			}
		})
	}
}
