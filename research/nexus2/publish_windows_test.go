//go:build go1.27 && windows

package nexus2

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNX2WindowsLongPathRename(t *testing.T) {
	parent := t.TempDir()
	for len(parent) < 285 {
		parent = filepath.Join(parent, strings.Repeat("d", 40))
	}
	if e := os.MkdirAll(parent, 0700); e != nil {
		t.Fatal(e)
	}
	old, new := filepath.Join(parent, "source"), filepath.Join(parent, "Über")
	if e := os.Mkdir(old, 0700); e != nil {
		t.Fatal(e)
	}
	if e := renameNoReplace(old, new); e != nil {
		t.Fatal(e)
	}
	if i, e := os.Stat(new); e != nil || !i.IsDir() {
		t.Fatal(e)
	}
	if e := os.Mkdir(old, 0700); e != nil {
		t.Fatal(e)
	}
	if e := renameNoReplace(old, new); e == nil {
		t.Fatal("overwrote destination")
	}
	for _, path := range []string{`relative`, `\\server\share\file`, `\\?\C:\path`, `C:\path:stream`} {
		if _, e := extendedLocalPath(path); e == nil {
			t.Fatalf("unsupported path accepted: %s", path)
		}
	}
}
