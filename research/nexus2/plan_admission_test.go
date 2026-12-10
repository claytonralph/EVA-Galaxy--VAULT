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

// Pass-1 results expose catalogue metadata for review. A caller accidentally
// mutating it must not cause a signed, internally inconsistent archive.
func TestNX2PlanMutationAdmission(t *testing.T) {
	ctx := context.Background()
	f := modeFixtures(t)[1]
	for _, c := range []struct {
		name   string
		mutate func(*Plan)
	}{
		{"nil-catalogue", func(p *Plan) { p.Cat = nil }},
		{"nil-source", func(p *Plan) { p.src = nil }},
		{"chunk-count", func(p *Plan) { p.N++ }},
		{"meta-count", func(p *Plan) { p.Cat.M++ }},
		{"logical-total", func(p *Plan) { p.Cat.Logical++ }},
		{"encoded-total", func(p *Plan) { p.Cat.Data++ }},
		{"padding", func(p *Plan) { p.Cat.Pad = PadPadme }},
		{"compression", func(p *Plan) { p.Cat.Compress = CompressZstd }},
		{"digest", func(p *Plan) { p.Cat.Entries[1].Digest[0] ^= 1 }},
		{"path", func(p *Plan) { p.Cat.Entries[1].Path = "d/b.bin" }},
		{"empty-entries", func(p *Plan) { p.Cat.Entries = nil; p.Cat.Data = 0; p.Cat.Logical = 0 }},
		{"private-catalogue", func(p *Plan) { p.catalogue[0] ^= 1 }},
		{"policy-option", func(p *Plan) { p.opt.Pad = true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := PlanArchive(ctx, smallSource(), Options{})
			if err != nil {
				t.Fatal(err)
			}
			c.mutate(p)
			var out bytes.Buffer
			if _, err = Write(ctx, &out, p, sealParams(t, f), signer(t)); !errors.Is(err, ErrSource) || out.Len() != 0 {
				t.Fatalf("invalid plan emitted %d bytes: %v", out.Len(), err)
			}
			dir := t.TempDir()
			r, err := CreateFile(ctx, filepath.Join(dir, "archive.egvx"), p, sealParams(t, f), signer(t))
			if !errors.Is(err, ErrSource) || r.Published || r.Residue != "" {
				t.Fatalf("invalid plan published or retained: %+v %v", r, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatal(entries, err)
			}
		})
	}
	t.Run("valid-control", func(t *testing.T) {
		src := smallSource()
		p, err := PlanArchive(ctx, src, Options{})
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if _, err = Write(ctx, &out, p, sealParams(t, f), signer(t)); err != nil {
			t.Fatal(err)
		}
		st := newMemStage()
		if _, err = extractBytes(t, ctx, out.Bytes(), f.open, f.mode, nil, st); err != nil {
			t.Fatal(err)
		}
		sameContent(t, src, st)
	})
}
