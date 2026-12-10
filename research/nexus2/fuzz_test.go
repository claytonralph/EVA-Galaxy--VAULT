//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
)

func FuzzCatalogue(f *testing.F) {
	src := fixtureSource()
	plan, err := PlanArchive(context.Background(), src, Options{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(plan.catalogue)
	f.Add([]byte(catalogueMagic))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4*ChunkBytes {
			return
		}
		m := (len(b) + ChunkBytes - 1) / ChunkBytes
		if m == 0 {
			m = 1
		}
		sec := make([]byte, m*ChunkBytes)
		copy(sec, b)
		c, ok := ParseCatalogue(sec)
		if !ok {
			return
		}
		// Anything accepted must be canonical: it re-encodes to the same bytes.
		enc := c.Encode()
		if !bytes.Equal(enc, sec[:len(enc)]) || !c.Validate() {
			t.Fatal("accepted non-canonical catalogue")
		}
	})
}

func FuzzZstdFrameHeader(f *testing.F) {
	f.Add([]byte{0x28, 0xB5, 0x2F, 0xFD, 0x20, 200, 0}, uint32(200))
	f.Add([]byte{0x28, 0xB5, 0x2F, 0xFD, 0x40, 0x50, 0, 1, 0}, uint32(512))
	f.Fuzz(func(t *testing.T, b []byte, logical uint32) {
		if !CheckZstdFrame(b, logical) {
			return
		}
		// Accepted: Zstandard magic, no dictionary, no checksum, reserved/unused bits zero.
		if len(b) < 6 || !bytes.Equal(b[:4], []byte{0x28, 0xB5, 0x2F, 0xFD}) || b[4]&0x1F != 0 {
			t.Fatal("accepted out-of-profile frame")
		}
		if b[4]&0x20 != 0 && logical > ZstdWindowMax {
			t.Fatal("single-segment window above 1 MiB")
		}
	})
}

func FuzzNames(f *testing.F) {
	for _, s := range []string{"a", "docs/über", "CON", "a/../b", "日本語", "x~1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ValidPath(s) {
			if len(s) > MaxPathBytes || bytes.Count([]byte(s), []byte("/")) >= MaxDepth {
				t.Fatal("path caps")
			}
			for _, c := range bytes.Split([]byte(s), []byte("/")) {
				if !ValidComponent(string(c)) {
					t.Fatal("path accepted with invalid component")
				}
			}
		}
	})
}

// FuzzExtractStream encrypts and SIGNS arbitrary data-section plaintext
// under a real archive's keys (the strongest sender-side adversary) and
// requires the reader to either accept exactly the catalogue's content or
// reject with ErrContent, never panic, and never leave staged data unaborted.
var fuzzOnce sync.Once
var fuzzFg *forger
var fuzzFix modeFixture
var fuzzM uint32
var fuzzCat []byte

func FuzzExtractStream(f *testing.F) {
	fuzzOnce.Do(func() {
		fuzzFix = modeFixtures(f)[1]
		src := &memSource{dirs: []string{"d"}, files: map[string][]byte{"d/a.bin": pattern(150000, 9), "e.txt": []byte("hello")}}
		archive, plan, _ := build(f, fuzzFix, src, Options{})
		fuzzFg = newForger(f, archive, fuzzFix)
		fuzzM = plan.Cat.M
		pt := fuzzFg.plaintext(f, archive, fuzzM)
		fuzzCat = pt[:int(fuzzM)*ChunkBytes]
	})
	n := int(fuzzFg.h.ChunkCount)
	f.Add([]byte{}, uint16(0))
	f.Add([]byte{0, 0, 2, 0x49, 0xf0, 0, 2, 0x49, 0xf0}, uint16(0))
	f.Fuzz(func(t *testing.T, data []byte, metaFlip uint16) {
		dataCap := (n - int(fuzzM)) * ChunkBytes
		if len(data) > dataCap {
			return
		}
		p := make([]byte, n*ChunkBytes)
		copy(p, fuzzCat)
		if metaFlip != 0 {
			p[int(metaFlip)%len(fuzzCat)] ^= byte(metaFlip >> 8)
		}
		copy(p[len(fuzzCat):], data)
		a := fuzzFg.seal(t, p, fuzzM)
		st := newMemStage()
		_, err := extractBytes(t, context.Background(), a, fuzzFix.open, fuzzFix.mode, nil, st)
		if err != nil && !errors.Is(err, ErrContent) {
			t.Fatal("unexpected class", err)
		}
		if err != nil && st.files != nil && len(st.files) > 0 && !st.aborted {
			t.Fatal("staged without abort")
		}
	})
}
