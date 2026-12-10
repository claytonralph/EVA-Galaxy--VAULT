//go:build windows

package fsidentity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPinnedDirectoryIdentity(t *testing.T) {
	p := t.TempDir()
	r, e := os.OpenRoot(p)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	a, e := r.Stat(".")
	if e != nil {
		t.Fatal(e)
	}
	b, e := Lstat(p)
	if e != nil || !os.SameFile(a, b) {
		t.Fatal("pinned directory identity", e)
	}
	f, e := r.OpenFile("public.txt", os.O_CREATE|os.O_RDWR|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	a, e = f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	b, e = Lstat(filepath.Join(p, "public.txt"))
	if e != nil || !os.SameFile(a, b) {
		t.Fatal("pinned file identity", e)
	}
}
