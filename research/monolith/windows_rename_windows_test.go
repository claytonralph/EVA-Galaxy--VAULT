package monolith

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsRenameCandidate(t *testing.T) {
	for _, kind := range []string{"absent", "file", "directory", "nonempty"} {
		t.Run(kind, func(t *testing.T) {
			p := t.TempDir()
			f, e := os.Open(p)
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			src, dst := filepath.Join(p, "source"), filepath.Join(p, "資料")
			if e = os.Mkdir(src, 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(src, "payload"), []byte("original"), 0600); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "file":
				e = os.WriteFile(dst, []byte("keep"), 0600)
			case "directory", "nonempty":
				e = os.Mkdir(dst, 0700)
				if e == nil && kind == "nonempty" {
					e = os.WriteFile(filepath.Join(dst, "keep"), []byte("keep"), 0600)
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			before, _ := os.Lstat(dst)
			e = windowsRenameCandidate(f, "source", "資料")
			if kind == "absent" {
				if e != nil {
					t.Fatal(e)
				}
				b, e := os.ReadFile(filepath.Join(dst, "payload"))
				if e != nil || string(b) != "original" {
					t.Fatal(e)
				}
				if _, e = os.Lstat(src); !os.IsNotExist(e) {
					t.Fatal(e)
				}
			} else {
				if e == nil {
					t.Fatal("overwrote destination")
				}
				after, e := os.Lstat(dst)
				if e != nil || !os.SameFile(before, after) {
					t.Fatal(e)
				}
				b, e := os.ReadFile(filepath.Join(src, "payload"))
				if e != nil || string(b) != "original" {
					t.Fatal(e)
				}
			}
		})
	}
}
