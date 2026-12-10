package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestReadVerifiedLabFile(t *testing.T) {
	for _, name := range []string{"valid", "empty", "wrong-digest", "changed-size", "replaced", "cancelled", "wrong-buffer", "symlink"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "fixture")
			original := []byte("public synthetic bytes")
			if name == "empty" {
				original = nil
			}
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			info, err := captureLabSourceInfo(path, false)
			if err != nil {
				t.Fatal(err)
			}
			want := sha256.Sum256(original)
			dst := bytes.Repeat([]byte{9}, len(original))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "wrong-digest":
				want[0] ^= 1
			case "changed-size":
				if err := os.WriteFile(path, []byte("different"), 0600); err != nil {
					t.Fatal(err)
				}
			case "replaced", "symlink":
				other := filepath.Join(root, "other")
				if err := os.Rename(path, other); err != nil {
					t.Fatal(err)
				}
				if name == "symlink" {
					if err := os.Symlink(other, path); err != nil {
						t.Skip(err)
					}
				} else {
					if err := os.WriteFile(path, original, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
						t.Fatal(err)
					}
				}
			case "cancelled":
				cancel()
			case "wrong-buffer":
				dst = append(dst, 9)
			}
			err = readVerifiedLabFile(ctx, path, info, want, dst)
			if name == "valid" || name == "empty" {
				if err != nil || !bytes.Equal(dst, original) {
					t.Fatal(err, dst)
				}
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, original) {
					t.Fatal("source changed", err)
				}
			} else if err == nil || !bytes.Equal(dst, make([]byte, len(dst))) {
				t.Fatal("unexpected success or retained buffer", err, dst)
			}
		})
	}
}
