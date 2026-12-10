package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWorkspacePolicy(t *testing.T) {
	for _, name := range []string{"success", "retain", "failure", "incomplete", "replaced"} {
		t.Run(name, func(t *testing.T) {
			if name == "replaced" && runtime.GOOS == "windows" {
				t.Skip("open directory rename not qualified on Windows")
			}
			parent := t.TempDir()
			base := filepath.Join(parent, "workspace")
			if e := os.Mkdir(base, 0700); e != nil {
				t.Fatal(e)
			}
			sentinel := filepath.Join(parent, "original.txt")
			if e := os.WriteFile(sentinel, []byte("keep"), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(base, "temporary"), []byte("fixture"), 0600); e != nil {
				t.Fatal(e)
			}
			var log bytes.Buffer
			var err error
			completed := name != "incomplete"
			finish := workspaceFinish(base, name != "retain", &log)
			if name == "failure" {
				err = errors.New("fixture")
			}
			if name == "replaced" {
				if e := os.Rename(base, base+"-old"); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(base, 0700); e != nil {
					t.Fatal(e)
				}
			}
			finish(&err, &completed)
			_, e := os.Stat(base)
			if name == "success" {
				if err != nil || !os.IsNotExist(e) || !strings.Contains(log.String(), "Workspace removed:") {
					t.Fatal(err, e, log.String())
				}
			} else if e != nil {
				t.Fatal(e)
			}
			if name == "replaced" && (err == nil || !strings.Contains(log.String(), "uncertain")) {
				t.Fatal(err, log.String())
			}
			if p, e := os.ReadFile(sentinel); e != nil || string(p) != "keep" {
				t.Fatal(e)
			}
		})
	}
}
func TestCleanupRoundTrip(t *testing.T) {
	root := t.TempDir()
	if e := os.WriteFile(filepath.Join(root, "fixture"), []byte("public fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{{"--cleanup", "demo"}, {"--cleanup", "test-folder", "--non-sensitive", root}} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, &out, &errOut); code != 0 {
			t.Fatal(code, out.String(), errOut.String())
		}
		var workspace string
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.HasPrefix(line, "Workspace removed: ") {
				workspace = strings.TrimPrefix(line, "Workspace removed: ")
			}
		}
		if workspace == "" {
			t.Fatal(out.String())
		}
		if _, e := os.Lstat(workspace); !os.IsNotExist(e) {
			t.Fatal(e)
		}
	}
	if p, e := os.ReadFile(filepath.Join(root, "fixture")); e != nil || string(p) != "public fixture" {
		t.Fatal(e)
	}
}

func TestWorkspacePanicRetained(t *testing.T) {
	base := filepath.Join(t.TempDir(), "workspace")
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	func() {
		defer func() {
			if recover() != "fixture" {
				t.Fatal("panic not propagated")
			}
		}()
		var err error
		completed := false
		defer workspaceFinish(base, true, &out)(&err, &completed)
		panic("fixture")
	}()
	if _, err := os.Stat(base); err != nil || !strings.Contains(out.String(), "Workspace retained:") {
		t.Fatal(err, out.String())
	}
}
