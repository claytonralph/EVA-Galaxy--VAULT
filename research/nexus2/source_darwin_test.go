//go:build go1.27 && darwin

package nexus2

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

// macOS /var is normally a symlink; resolve only the generated test root,
// never silently normalise a caller's selected source.
func darwinTemp(t *testing.T) string {
	t.Helper()
	p, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestNX2DarwinSource(t *testing.T) {
	ctx := context.Background()
	r := darwinTemp(t)
	p := filepath.Join(r, "日本語.txt")
	data := []byte("synthetic APFS fixture")
	if e := os.WriteFile(p, data, 0600); e != nil {
		t.Fatal(e)
	}
	s, e := NewDarwinSource(ctx, r)
	if e != nil {
		t.Fatal(e)
	}
	f := modeFixtures(t)[1]
	a, _, _ := build(t, f, s, Options{})
	st := newMemStage()
	if _, e = extractBytes(t, ctx, a, f.open, f.mode, nil, st); e != nil || !bytes.Equal(st.files["日本語.txt"], data) {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(s.Recheck(ctx), ErrSource) {
		t.Fatal("mutation accepted")
	}
	for _, kind := range []string{"symlink", "hardlink", "fifo", "resource-fork", "ancestor-link"} {
		t.Run(kind, func(t *testing.T) {
			r := darwinTemp(t)
			p := filepath.Join(r, "file.txt")
			if e := os.WriteFile(p, data, 0600); e != nil {
				t.Fatal(e)
			}
			var e error
			switch kind {
			case "symlink":
				e = os.Symlink(p, filepath.Join(r, "link"))
			case "hardlink":
				e = os.Link(p, filepath.Join(r, "hard"))
			case "fifo":
				e = unix.Mkfifo(filepath.Join(r, "fifo"), 0600)
			case "resource-fork":
				e = unix.Setxattr(p, "com.apple.ResourceFork", data, 0)
			case "ancestor-link":
				d := darwinTemp(t)
				l := filepath.Join(d, "link")
				if e = os.Symlink(r, l); e != nil {
					t.Fatal(e)
				}
				r = l
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = NewDarwinSource(ctx, r); !errors.Is(e, ErrSource) {
				t.Fatal("unsupported source accepted", kind, e)
			}
		})
	}
}
