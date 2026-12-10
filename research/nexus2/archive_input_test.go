//go:build go1.27 && (linux || darwin || windows)

package nexus2

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestNX2ArchiveInputRegularOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "public.egvx")
	if err := os.WriteFile(path, []byte("public fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := openArchiveInput(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(b) != "public fixture" {
		t.Fatal(err, string(b))
	}
	for _, bad := range []string{"", dir, filepath.Join(dir, "missing.egvx")} {
		f, err := openArchiveInput(bad)
		if f != nil {
			f.Close()
			t.Fatalf("opened %q", bad)
		}
		if !errors.Is(err, ErrPublic) {
			t.Fatal(bad, err)
		}
	}
	// A hard-linked archive is refused by the laboratory source policy.
	link := filepath.Join(dir, "linked.egvx")
	if err = os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{path, link} {
		f, err = openArchiveInput(bad)
		if f != nil {
			f.Close()
			t.Fatal("hardlink opened")
		}
		if !errors.Is(err, ErrPublic) {
			t.Fatal(err)
		}
	}
}

type cancelOnEOF struct {
	r      *bytes.Reader
	cancel context.CancelFunc
}

func (r cancelOnEOF) Read(p []byte) (int, error) {
	n, e := r.r.Read(p)
	if e == io.EOF {
		r.cancel()
	}
	return n, e
}

func TestNX2CancellationBoundaries(t *testing.T) {
	f := modeFixtures(t)[1]
	archive, _, _ := build(t, f, smallSource(), Options{})
	pinned := signer(t).Public()
	t.Run("public-eof", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ins, e := Inspect(ctx, cancelOnEOF{bytes.NewReader(archive), cancel}, uint64(len(archive)), pinned)
		if ins != nil || !errors.Is(e, ErrCancelled) {
			t.Fatal(ins, e)
		}
	})
	t.Run("public-truncated", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ins, e := Inspect(ctx, cancelOnEOF{bytes.NewReader(archive[:5]), cancel}, uint64(len(archive)), pinned)
		if ins != nil || !errors.Is(e, ErrCancelled) {
			t.Fatal(ins, e)
		}
	})
	t.Run("before-file-open", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r, e := ExtractFile(ctx, "missing", t.TempDir(), "restored", pinned, func(*Inspection) (Keys, error) { t.Fatal("credential invoked"); return Keys{}, ErrPublic }, nil, Limits{}, nil)
		if r.Published || !errors.Is(e, ErrCancelled) {
			t.Fatal(r, e)
		}
	})
	t.Run("plan-eof", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		_, e := fileBlocks(ctx, cancelOnEOF{bytes.NewReader([]byte("a")), cancel}, 1, Options{}, make([]byte, BlockLogical), func(byte, []byte, []byte) error { return nil })
		if !errors.Is(e, ErrCancelled) {
			t.Fatal(e)
		}
	})
	t.Run("partial-admission", func(t *testing.T) {
		ctx := context.Background()
		ins, e := Inspect(ctx, bytes.NewReader(archive), uint64(len(archive)), pinned)
		if e != nil {
			t.Fatal(e)
		}
		keys, e := OpenKeys(limiter(t), ins, f.open, policy(f.mode))
		if e != nil {
			t.Fatal(e)
		}
		defer keys.Clear()
		s := newMemStage()
		sum, e := Extract(ctx, bytes.NewReader(archive), ins, keys, nil, func(*Catalogue) (Stage, error) { return s, ErrStage })
		if !errors.Is(e, ErrStage) || !s.aborted || sum.Catalogue != nil {
			t.Fatal(sum, e, s.aborted)
		}
	})
}
