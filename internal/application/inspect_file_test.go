package application

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestInspectStableFile(t *testing.T) {
	for _, name := range []string{"complete", "exact-limit", "partial", "oversize", "empty", "directory", "missing", "symlink", "cancel", "cancel-during", "inspect-error", "replacement", "changed-size"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root := t.TempDir()
			path := filepath.Join(root, "fixture")
			data := []byte("public fixture")
			limit := int64(32)
			if name == "empty" {
				data = nil
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "exact-limit":
				limit = int64(len(data))
			case "oversize":
				limit = 1
			case "directory":
				path = root
			case "missing":
				path = filepath.Join(root, "missing")
			case "symlink":
				link := filepath.Join(root, "link")
				if err := os.Symlink(path, link); err != nil {
					t.Skip(err)
				}
				path = link
			case "cancel":
				cancel()
			}
			calls := 0
			got, err := InspectStableFile(ctx, path, limit, func(r io.Reader, n int64) (string, error) {
				calls++
				if n != int64(len(data)) {
					t.Fatal(n)
				}
				if name == "partial" {
					return "unverified", nil
				}
				b, err := io.ReadAll(r)
				if err != nil || string(b) != string(data) {
					t.Fatal(err, string(b))
				}
				switch name {
				case "cancel-during":
					cancel()
				case "inspect-error":
					return "unverified", errors.New("fixture")
				case "replacement":
					info, e := os.Stat(path)
					if e != nil {
						t.Fatal(e)
					}
					if e := os.Rename(path, filepath.Join(root, "original")); e != nil {
						if runtime.GOOS == "windows" && (errors.Is(e, syscall.Errno(32)) || errors.Is(e, os.ErrPermission)) {
							return "", e // blocked mutation; do not report an inspection result
						}
						t.Fatal(e)
					}
					if e := os.WriteFile(path, data, 0600); e != nil {
						t.Fatal(e)
					}
					if e := os.Chtimes(path, info.ModTime(), info.ModTime()); e != nil {
						t.Fatal(e)
					}
				case "changed-size":
					if e := os.WriteFile(path, []byte("longer public fixture"), 0600); e != nil {
						if runtime.GOOS == "windows" && (errors.Is(e, syscall.Errno(32)) || errors.Is(e, os.ErrPermission)) {
							return "", e
						}
						t.Fatal(e)
					}
				}
				return string(b), nil
			})
			ok := name == "complete" || name == "exact-limit"
			if ok {
				if err != nil || got != string(data) || calls != 1 {
					t.Fatal(got, err, calls)
				}
			} else if err == nil || got != "" {
				t.Fatal(got, err)
			}
			switch name {
			case "oversize", "empty", "directory", "missing", "symlink", "cancel":
				if calls != 0 {
					t.Fatal("premature inspection")
				}
			}
			if ok {
				b, e := os.ReadFile(path)
				if e != nil || string(b) != string(data) {
					t.Fatal(e)
				}
			}
		})
	}
}

func TestInspectionClosedHandleIdentity(t *testing.T) {
	t.Run("replacement", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "file")
		data := []byte("public fixture")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		before, err := f.Stat()
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
		if err := os.Rename(path, filepath.Join(root, "original")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
			t.Fatal(err)
		}
		current, err := os.Lstat(path)
		if err != nil || sameInspectionFile(before, current) {
			t.Fatal("replacement not detected", err)
		}
	})
}
