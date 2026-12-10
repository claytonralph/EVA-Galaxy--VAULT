//go:build go1.27 && windows

package nexus2

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNX2WindowsSource(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	p := filepath.Join(root, "Über.txt")
	data := []byte("synthetic NTFS fixture")
	if e := os.WriteFile(p, data, 0600); e != nil {
		t.Fatal(e)
	}
	s, e := NewWindowsSource(ctx, root)
	if e != nil {
		t.Fatal("local fixed NTFS test root rejected", e)
	}
	f := modeFixtures(t)[1]
	a, _, _ := build(t, f, s, Options{})
	st := newMemStage()
	if _, e = extractBytes(t, ctx, a, f.open, f.mode, nil, st); e != nil || !bytes.Equal(st.files["Über.txt"], data) {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(s.Recheck(ctx), ErrSource) {
		t.Fatal("mutation accepted")
	}
	for _, kind := range []string{"hardlink", "ads", "directory-ads", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			r := t.TempDir()
			p := filepath.Join(r, "file.txt")
			if e := os.WriteFile(p, data, 0600); e != nil {
				t.Fatal(e)
			}
			var e error
			switch kind {
			case "hardlink":
				e = os.Link(p, filepath.Join(r, "alias.txt"))
			case "ads":
				e = os.WriteFile(p+":hidden", data, 0600)
			case "directory-ads":
				d := filepath.Join(r, "dir")
				if e = os.Mkdir(d, 0700); e != nil {
					t.Fatal(e)
				}
				e = os.WriteFile(d+":hidden", data, 0600)
			case "symlink":
				e = os.Symlink(p, filepath.Join(r, "link.txt"))
			}
			if e != nil {
				if kind == "symlink" {
					t.Skip("symlink creation unavailable", e)
				}
				t.Fatal(e)
			}
			if _, e = NewWindowsSource(ctx, r); !errors.Is(e, ErrSource) {
				t.Fatal("unsupported source accepted", kind, e)
			}
		})
	}
}
func TestNX2WindowsStreamRecord(t *testing.T) {
	b := make([]byte, 38)
	binary.LittleEndian.PutUint32(b[4:], 14)
	for i, c := range []byte("::$DATA") {
		binary.LittleEndian.PutUint16(b[24+2*i:], uint16(c))
	}
	if !winUnnamedStream(b, false) {
		t.Fatal("unnamed rejected")
	}
	for _, n := range []int{0, 7, 23, 37} {
		if winUnnamedStream(b[:n], false) {
			t.Fatal("truncated accepted", n)
		}
	}
	binary.LittleEndian.PutUint32(b, 40)
	if winUnnamedStream(b, false) {
		t.Fatal("additional stream accepted")
	}
}
