//go:build linux || darwin

package application

import (
	"context"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectionRejectsRestoredMtime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fixture")
	if err := os.WriteFile(p, []byte("public fixture A"), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	result, err := InspectStableFile(context.Background(), p, 64, func(r io.Reader, _ int64) (string, error) {
		b, e := io.ReadAll(r)
		if e != nil {
			return "", e
		}
		if e = os.WriteFile(p, []byte("public fixture B"), 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.Chtimes(p, st.ModTime(), st.ModTime()); e != nil {
			t.Fatal(e)
		}
		return string(b), nil
	})
	if err == nil || result != "" {
		t.Fatalf("changed file admitted: %q, %v", result, err)
	}
}

// A deterministic replacement between classification and the read-open step.
func TestInspectionRejectsSubstitutedLeaf(t *testing.T) {
	for _, kind := range []string{"fifo", "symlink", "different-regular", "missing"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			p := filepath.Join(root, "fixture")
			old := filepath.Join(root, "old")
			if err := os.WriteFile(p, []byte("public fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			initial, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(p, old); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "fifo":
				err = unix.Mkfifo(p, 0600)
			case "symlink":
				err = os.Symlink(old, p)
			case "different-regular":
				err = os.WriteFile(p, []byte("public fixture"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			f, err := openInspectionFile(p, initial)
			if f != nil {
				f.Close()
				t.Fatal("substituted leaf opened")
			}
			if err == nil {
				t.Fatal("expected refusal")
			}
		})
	}
}

func TestInspectionRejectsAddedHardlink(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "fixture")
	if err := os.WriteFile(p, []byte("public fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := InspectStableFile(context.Background(), p, 64, func(r io.Reader, _ int64) (string, error) {
		b, e := io.ReadAll(r)
		if e != nil {
			return "", e
		}
		if e := os.Link(p, filepath.Join(root, "alias")); e != nil {
			t.Fatal(e)
		}
		return string(b), nil
	})
	if err == nil || got != "" {
		t.Fatalf("link mutation accepted: %q, %v", got, err)
	}
}
