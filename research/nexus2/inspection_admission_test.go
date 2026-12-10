//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// An admission hook may decide resource policy, not rewrite authenticated metadata.
func TestNX2AdmissionCatalogueIsolation(t *testing.T) {
	ctx := context.Background()
	f := modeFixtures(t)[1]
	src := smallSource()
	archive, plan, _ := build(t, f, src, Options{})
	fg := newForger(t, archive, f)
	defer fg.keys.Clear()
	pt := fg.plaintext(t, archive, plan.Cat.M)
	cat := *plan.Cat
	cat.Entries = append([]Entry(nil), plan.Cat.Entries...)
	cat.Entries[1].Digest[0] ^= 1
	copy(pt, cat.Encode())
	forged := fg.seal(t, pt, cat.M)
	for _, c := range []struct {
		name   string
		input  []byte
		mutate func(*Catalogue)
	}{
		{"rename", archive, func(c *Catalogue) { c.Entries[1].Path = "d/renamed.bin" }},
		{"logical-total", archive, func(c *Catalogue) { c.Logical = 0 }},
		{"encoded-total", archive, func(c *Catalogue) { c.Data = 0 }},
		{"drop-entries", archive, func(c *Catalogue) { c.Entries = nil }},
		{"digest-repair", forged, func(c *Catalogue) { c.Entries[1].Digest[0] ^= 1 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			ins, e := Inspect(ctx, bytes.NewReader(c.input), uint64(len(c.input)), signer(t).Public())
			if e != nil {
				t.Fatal(e)
			}
			keys, e := OpenKeys(limiter(t), ins, f.open, policy(f.mode))
			if e != nil {
				t.Fatal(e)
			}
			defer keys.Clear()
			st := newMemStage()
			sum, e := Extract(ctx, bytes.NewReader(c.input), ins, keys, nil, func(cat *Catalogue) (Stage, error) { c.mutate(cat); return st, nil })
			if !errors.Is(e, ErrStage) || !st.aborted || sum.Catalogue != nil || len(st.files) != 0 {
				t.Fatalf("mutated catalogue accepted or incorrectly rejected: summary=%+v aborted=%t err=%v", sum, st.aborted, e)
			}
		})
	}
	t.Run("delayed-mutation", func(t *testing.T) {
		ins, e := Inspect(ctx, bytes.NewReader(archive), uint64(len(archive)), signer(t).Public())
		if e != nil {
			t.Fatal(e)
		}
		keys, e := OpenKeys(limiter(t), ins, f.open, policy(f.mode))
		if e != nil {
			t.Fatal(e)
		}
		defer keys.Clear()
		st := newMemStage()
		var seen *Catalogue
		st.onWrite = func() {
			seen.Entries[1].Digest[0] ^= 1
			seen.Logical = 0
			seen.Entries[len(seen.Entries)-1].Path = "renamed.txt"
		}
		sum, e := Extract(ctx, bytes.NewReader(archive), ins, keys, nil, func(cat *Catalogue) (Stage, error) { seen = cat; return st, nil })
		if e != nil || sum.Logical != plan.Cat.Logical {
			t.Fatal(sum, e)
		}
		sameContent(t, src, st)
	})
}

func TestNX2InspectionMutationAdmission(t *testing.T) {
	ctx := context.Background()
	f := modeFixtures(t)[1]
	archive, _, _ := build(t, f, smallSource(), Options{})
	fresh := func(t *testing.T) *Inspection {
		ins, e := Inspect(ctx, bytes.NewReader(archive), uint64(len(archive)), signer(t).Public())
		if e != nil {
			t.Fatal(e)
		}
		return ins
	}
	for _, c := range []struct {
		name   string
		mutate func(*Inspection)
	}{
		{"nil-header", func(i *Inspection) { i.Header = nil }},
		{"header-count", func(i *Inspection) { i.Header.ChunkCount++ }},
		{"header-encapsulation", func(i *Inspection) { i.Header.Slots[0].Enc[0] ^= 1 }},
		{"core", func(i *Inspection) { i.Core[0] ^= 1 }},
		{"header-hash", func(i *Inspection) { i.HH[0] ^= 1 }},
		{"chunk-count", func(i *Inspection) { i.N++ }},
		{"stream-digest", func(i *Inspection) { i.StreamDigest[0] ^= 1 }},
		{"trailer", func(i *Inspection) { i.Trailer[0] ^= 1 }},
		{"size", func(i *Inspection) { i.Size++ }},
		{"fabricated-view", func(i *Inspection) {
			*i = Inspection{Header: i.Header, Core: i.Core, HH: i.HH, N: i.N, StreamDigest: i.StreamDigest, Trailer: i.Trailer, Size: i.Size}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ins := fresh(t)
			keys, e := OpenKeys(limiter(t), ins, f.open, policy(f.mode))
			if e != nil {
				t.Fatal(e)
			}
			defer keys.Clear()
			c.mutate(ins)
			k, e := OpenKeys(limiter(t), ins, f.open, policy(f.mode))
			k.Clear()
			if !errors.Is(e, credential.ErrAdmission) {
				t.Errorf("mutated inspection credential step: %v", e)
			}
			called := false
			sum, e := Extract(ctx, bytes.NewReader(archive), ins, keys, nil, func(*Catalogue) (Stage, error) { called = true; return newMemStage(), nil })
			if !errors.Is(e, ErrContent) || called || sum.Catalogue != nil {
				t.Errorf("mutated inspection extraction: called=%t err=%v", called, e)
			}
		})
	}
	t.Run("callback-mutation", func(t *testing.T) {
		ins := fresh(t)
		keys, e := OpenKeys(limiter(t), ins, f.open, policy(f.mode))
		if e != nil {
			t.Fatal(e)
		}
		defer keys.Clear()
		st := newMemStage()
		sum, e := Extract(ctx, bytes.NewReader(archive), ins, keys, nil, func(*Catalogue) (Stage, error) {
			ins.Trailer[0] ^= 1
			ins.StreamDigest[0] ^= 1
			ins.N = 0
			return st, nil
		})
		if e != nil || sum.Catalogue == nil {
			t.Fatal(sum, e)
		}
		sameContent(t, smallSource(), st)
	})
}
