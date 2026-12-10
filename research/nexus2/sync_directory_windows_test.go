//go:build go1.27 && windows

package nexus2

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
)

// TestWindowsDirectoryFlushAdmission isolates the actual directory durability
// contract. Do not treat a failure as a successful file publication.
func TestWindowsDirectoryFlushAdmission(t *testing.T) {
	parent := t.TempDir()
	if err := syncDirectory(parent); err != nil {
		t.Fatal("before writing:", err)
	}
	old := filepath.Join(parent, "stage.txt")
	next := filepath.Join(parent, "published.txt")
	f, err := os.OpenFile(old, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("public Windows qualification"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Sync(); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if err = syncDirectory(parent); err != nil {
		t.Fatal("before rename:", err)
	}
	if err = renameNoReplace(old, next); err != nil {
		t.Fatal(err)
	}
	if err = syncDirectory(parent); err != nil {
		t.Fatal("after rename:", err)
	}
	if got, err := os.ReadFile(next); err != nil || string(got) != "public Windows qualification" {
		t.Fatal(err)
	}
	// A held os.Root is part of the real GUARDIAN transaction.
	r, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	d, err := r.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	if err = syncOpenedDirectory(d); err != nil {
		t.Fatal("held root:", err)
	}
}

func TestWindowsDirectoryFlushNestedRoot(t *testing.T) {
	parent := t.TempDir()
	if err := os.Mkdir(filepath.Join(parent, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	d, err := r.Open("nested")
	if err != nil {
		t.Fatal(err)
	}
	if err := syncOpenedDirectory(d); err != nil {
		t.Fatal("root-relative directory:", err)
	}
}

func TestWindowsDirectoryFlushIdentityMismatch(t *testing.T) {
	a, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	x, err := winSourceIdentity(windows.Handle(a.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	y, err := winSourceIdentity(windows.Handle(b.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if !sameFlushDirectory(x, x) || sameFlushDirectory(x, y) {
		t.Fatal("directory identity comparison")
	}
}
