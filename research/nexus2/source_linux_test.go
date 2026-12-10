//go:build go1.27 && linux

package nexus2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestNX2LinuxSourceRoundTrip(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "Über"), 0700); e != nil {
		t.Fatal(e)
	}
	data := []byte("synthetic source file")
	if e := os.WriteFile(filepath.Join(root, "Über", "日本語.txt"), data, 0600); e != nil {
		t.Fatal(e)
	}
	s, e := NewLinuxSource(ctx, root)
	if e != nil {
		t.Fatal(e)
	}
	f := modeFixtures(t)[1]
	a, _, _ := build(t, f, s, Options{})
	st := newMemStage()
	if _, e = extractBytes(t, ctx, a, f.open, f.mode, nil, st); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(st.files["Über/日本語.txt"], data) {
		t.Fatal("wrong contents")
	}
}
func TestNX2LinuxSourceRefusal(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo", "hardlink", "root-link", "ancestor-link", "invalid-name", "added-file", "replaced-file", "mutated-file", "removed-file", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			r := t.TempDir()
			p := filepath.Join(r, "file.txt")
			if e := os.WriteFile(p, []byte("fixture"), 0600); e != nil {
				t.Fatal(e)
			}
			s, e := NewLinuxSource(ctx, r)
			if e != nil {
				t.Fatal(e)
			}
			var action error
			switch kind {
			case "symlink":
				action = os.Symlink(p, filepath.Join(r, "link"))
			case "fifo":
				action = unix.Mkfifo(filepath.Join(r, "fifo"), 0600)
			case "hardlink":
				action = os.Link(p, filepath.Join(r, "hard"))
			case "invalid-name":
				action = os.WriteFile(filepath.Join(r, "bad:name"), nil, 0600)
			case "root-link", "ancestor-link":
				d := t.TempDir()
				l := filepath.Join(d, "link")
				if e := os.Symlink(r, l); e != nil {
					t.Fatal(e)
				}
				if kind == "ancestor-link" {
					if e := os.Mkdir(filepath.Join(r, "dir"), 0700); e != nil {
						t.Fatal(e)
					}
					l = filepath.Join(l, "dir")
				}
				if _, e := NewLinuxSource(ctx, l); e == nil {
					t.Fatal("link accepted")
				}
				return
			case "added-file":
				action = os.WriteFile(filepath.Join(r, "added"), nil, 0600)
			case "replaced-file":
				if e := os.Rename(p, filepath.Join(r, "old")); e != nil {
					t.Fatal(e)
				}
				action = os.WriteFile(p, []byte("fixture"), 0600)
			case "mutated-file":
				action = os.WriteFile(p, []byte("different"), 0600)
			case "removed-file":
				action = os.Remove(p)
			case "cancel":
				c, cancel := context.WithCancel(ctx)
				cancel()
				if !errors.Is(s.Recheck(c), ErrCancelled) {
					t.Fatal("cancel not preserved")
				}
				return
			}
			if action != nil {
				t.Fatal(action)
			}
			if e := s.Recheck(ctx); e == nil {
				t.Fatal("changed source accepted")
			}
		})
	}
}
func TestNX2LinuxSourceRejectsChangeBetweenPasses(t *testing.T) {
	ctx := context.Background()
	r := t.TempDir()
	p := filepath.Join(r, "file.txt")
	if e := os.WriteFile(p, []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := NewLinuxSource(ctx, r)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := PlanArchive(ctx, s, Options{})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, []byte("new content"), 0600); e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	_, e = Write(ctx, &out, plan, sealParams(t, modeFixtures(t)[1]), signer(t))
	if !errors.Is(e, ErrSource) || out.Len() != 0 {
		t.Fatal(e, out.Len())
	}
}

// Full on-disk signed NX2 fixture path, deliberately isolated from the app.
func TestNX2LinuxFilesystemAllModes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	payload := bytes.Repeat([]byte("public laboratory fixture 日本語\n"), 4096)
	if e := os.Mkdir(filepath.Join(root, "Über"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "Über", "日本語.txt"), payload, 0600); e != nil {
		t.Fatal(e)
	}
	opts := []Options{{Pad: true}}
	if DefaultCodec != nil {
		opts = append(opts, Options{Pad: true, Compress: true, Codec: DefaultCodec})
	}
	for _, f := range modeFixtures(t) {
		for _, opt := range opts {
			t.Run(fmt.Sprintf("mode-%d-compress-%t", f.mode, opt.Compress), func(t *testing.T) {
				src, e := NewLinuxSource(ctx, root)
				if e != nil {
					t.Fatal(e)
				}
				plan, e := PlanArchive(ctx, src, opt)
				if e != nil {
					t.Fatal(e)
				}
				dir := t.TempDir()
				path := filepath.Join(dir, "synthetic.egvx")
				sig := signer(t)
				if _, e = CreateFile(ctx, path, plan, sealParams(t, f), sig); e != nil {
					t.Fatal(e)
				}
				out := t.TempDir()
				j, e := resource.OpenLifecycleJournal(filepath.Join(dir, "nx2.vj01"))
				if e != nil {
					t.Fatal(e)
				}
				defer j.Close()
				res, e := ExtractFile(ctx, path, out, "restored", sig.Public(), opener(t, f), opt.Codec, Limits{}, j)
				if e != nil || !res.Published || res.Residue != "" {
					t.Fatal(res, e)
				}
				got, e := os.ReadFile(filepath.Join(out, "restored", "Über", "日本語.txt"))
				if e != nil || !bytes.Equal(got, payload) {
					t.Fatal("wrong restored content", e)
				}
				snap, e := j.Snapshot()
				if e != nil || snap.Pending != 0 || snap.Retained != 0 {
					t.Fatal(snap, e)
				}
			})
		}
	}
}
