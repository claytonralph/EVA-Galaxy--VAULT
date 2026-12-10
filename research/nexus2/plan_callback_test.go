//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type planRecheckSource struct {
	*memSource
	callback func()
}

func (s *planRecheckSource) Recheck(context.Context) error {
	if s.callback != nil {
		s.callback()
	}
	return nil
}

type planCallbackWriter struct {
	bytes.Buffer
	callback func()
}

func (w *planCallbackWriter) Write(p []byte) (int, error) {
	if w.callback != nil {
		f := w.callback
		w.callback = nil
		f()
	}
	return w.Buffer.Write(p)
}

// A synchronous callback may retain and edit the caller-owned planning view.
// A successful write must still match the exact original admitted plan.
func TestNX2PlanCallbackIsolation(t *testing.T) {
	ctx := context.Background()
	f := modeFixtures(t)[1]
	t.Run("final-source-recheck", func(t *testing.T) {
		src := &planRecheckSource{memSource: smallSource()}
		p, err := PlanArchive(ctx, src, Options{})
		if err != nil {
			t.Fatal(err)
		}
		wantN := p.N
		count := 0
		src.callback = func() {
			count++
			if count == 2 {
				p.N++
			}
		}
		var out bytes.Buffer
		r, err := Write(ctx, &out, p, sealParams(t, f), signer(t))
		if err != nil {
			t.Fatal(err)
		}
		if count != 2 || p.N != wantN+1 {
			t.Fatal("callback not exercised")
		}
		if r.Header.ChunkCount != wantN || r.Bytes != uint64(out.Len()) {
			t.Fatalf("success with inconsistent result: header=%d bytes=%d actual=%d", r.Header.ChunkCount, r.Bytes, out.Len())
		}
		st := newMemStage()
		if _, err = extractBytes(t, ctx, out.Bytes(), f.open, f.mode, nil, st); err != nil {
			t.Fatal(err)
		}
		sameContent(t, src.memSource, st)
	})
	t.Run("writer-catalogue-view", func(t *testing.T) {
		src := smallSource()
		p, err := PlanArchive(ctx, src, Options{})
		if err != nil {
			t.Fatal(err)
		}
		out := &planCallbackWriter{callback: func() { p.Cat.Entries[1].Digest[0] ^= 1 }}
		if _, err = Write(ctx, out, p, sealParams(t, f), signer(t)); err != nil {
			t.Fatal(err)
		}
		st := newMemStage()
		if _, err = extractBytes(t, ctx, out.Bytes(), f.open, f.mode, nil, st); err != nil {
			t.Fatal(err)
		}
		sameContent(t, src, st)
	})
}

func TestNX2PlanCallbackTransaction(t *testing.T) {
	ctx := context.Background()
	f := modeFixtures(t)[1]
	t.Run("publish-original-admitted-plan", func(t *testing.T) {
		src := &planRecheckSource{memSource: smallSource()}
		p, err := PlanArchive(ctx, src, Options{})
		if err != nil {
			t.Fatal(err)
		}
		src.callback = func() { p.Cat = nil; p.N = 0 }
		path := filepath.Join(t.TempDir(), "archive.egvx")
		r, err := CreateFile(ctx, path, p, sealParams(t, f), signer(t))
		if err != nil || !r.Published || !r.Durable || r.Residue != "" {
			t.Fatal(r, err)
		}
		b, err := os.ReadFile(path)
		if err != nil || uint64(len(b)) != r.Bytes {
			t.Fatal(len(b), r.Bytes, err)
		}
		st := newMemStage()
		if _, err = extractBytes(t, ctx, b, f.open, f.mode, nil, st); err != nil {
			t.Fatal(err)
		}
		sameContent(t, src.memSource, st)
	})
	t.Run("cancel-final-recheck", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		src := &planRecheckSource{memSource: smallSource()}
		p, err := PlanArchive(c, src, Options{})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		src.callback = func() {
			count++
			if count == 2 {
				cancel()
			}
		}
		dir := t.TempDir()
		r, err := CreateFile(c, filepath.Join(dir, "cancel.egvx"), p, sealParams(t, f), signer(t))
		if !errors.Is(err, ErrCancelled) || r.Published || r.Residue != "" || len(listDir(t, dir)) != 0 {
			t.Fatal(r, err)
		}
	})
	t.Run("cancel-final-recheck-stream", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		src := &planRecheckSource{memSource: smallSource()}
		p, err := PlanArchive(c, src, Options{})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		src.callback = func() {
			count++
			if count == 2 {
				cancel()
			}
		}
		var out bytes.Buffer
		r, err := Write(c, &out, p, sealParams(t, f), signer(t))
		if !errors.Is(err, ErrCancelled) || r.Bytes != 0 {
			t.Fatal(r, err)
		}
		if _, err = Inspect(ctx, bytes.NewReader(out.Bytes()), uint64(out.Len()), signer(t).Public()); err == nil {
			t.Fatal("cancelled stream has valid signature")
		}
	})
}
