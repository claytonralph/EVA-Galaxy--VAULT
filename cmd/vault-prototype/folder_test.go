package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSelectedFolder(t *testing.T) {
	for _, name := range []string{"complete", "empty", "no-consent", "relative", "over-cap", "symlink", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			file := filepath.Join(root, "fixture.txt")
			data := []byte("public test fixture")
			if name != "empty" {
				if err := os.WriteFile(file, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if name == "complete" {
				if err := os.Mkdir(filepath.Join(root, "nested"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "nested", "empty"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if name == "over-cap" {
				if err := os.Truncate(file, (64<<20)+1); err != nil {
					t.Fatal(err)
				}
			}
			if name == "symlink" {
				if err := os.Symlink(file, filepath.Join(root, "link")); err != nil {
					t.Skip(err)
				}
			}
			args := []string{"test-folder", "--non-sensitive", root}
			if name == "relative" {
				args[2] = "relative"
			}
			if name == "no-consent" {
				args[1] = "--unknown"
			}
			if name == "cancelled" {
				cancel()
			}
			var out, e bytes.Buffer
			code := run(ctx, args, &out, &e)
			// Only clean a private temporary directory created by this fixture.
			for _, line := range strings.Split(out.String(), "\n") {
				if strings.HasPrefix(line, "Test workspace: ") {
					p := strings.TrimPrefix(line, "Test workspace: ")
					if !strings.HasPrefix(filepath.Base(p), "eva-vault-folder-test-") {
						t.Fatal(p)
					}
					defer os.RemoveAll(p)
				}
			}
			if name == "complete" {
				if code != 0 || !strings.Contains(out.String(), "FOLDER TEST PASSED") {
					t.Fatal(code, out.String(), e.String())
				}
			} else if code == 0 {
				t.Fatal("invalid folder accepted", out.String())
			}
			if name != "empty" && name != "over-cap" {
				got, err := os.ReadFile(file)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatal("source changed", err)
				}
			}
		})
	}
}
