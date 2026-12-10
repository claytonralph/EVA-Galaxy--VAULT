//go:build go1.27 && nx2portable && finalis_lab && (linux || darwin || windows)

package nexus2

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestFinalisStreamSourceAdmission(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := filepath.Join(dir, "public.txt")
	if e := os.WriteFile(p, []byte("public data"), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := NewFinalisPublicSource(ctx, []string{p})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewFinalisPublicSource(ctx, []string{p, p}); !errors.Is(e, ErrSource) {
		t.Fatal("duplicate accepted", e)
	}
	if _, e = NewFinalisPublicSource(ctx, []string{dir}); !errors.Is(e, ErrSource) {
		t.Fatal("directory accepted", e)
	}
	if f, e := OpenFinalisStream(p, 1); e == nil {
		f.Close()
		t.Fatal("byte quota ignored")
	}
	es, e := s.Entries()
	if e != nil || len(es) != 1 || es[0].Size != 11 {
		t.Fatal(es, e)
	}
	es[0].Size = 0
	es, _ = s.Entries()
	if es[0].Size != 11 {
		t.Fatal("mutable source catalogue")
	}
	r, e := s.Open("public.txt")
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(r)
	if e != nil || string(b) != "public data" {
		t.Fatal(string(b), e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, []byte("public edit"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = s.Recheck(ctx); !errors.Is(e, ErrSource) {
		t.Fatal("mutation accepted", e)
	}
	if r, e = s.Open("public.txt"); e == nil {
		r.Close()
		t.Fatal("changed source reopened")
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = NewFinalisPublicSource(c, []string{p}); !errors.Is(e, ErrCancelled) {
		t.Fatal("cancelled import accepted", e)
	}
}
