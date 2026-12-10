//go:build go1.27

package nexus2

import (
	"bytes"
	"testing"
)

func singleFrameFixture(n byte, kind byte, body []byte) []byte {
	// Single segment, FCS <=255, exactly one block.
	h := uint32(n)<<3 | uint32(kind)<<1 | 1
	return append([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, n, byte(h), byte(h >> 8), byte(h >> 16)}, body...)
}
func TestNX2ZstdSingleFramePreflight(t *testing.T) {
	raw := singleFrameFixture(12, 0, bytes.Repeat([]byte("x"), 12))
	rle := singleFrameFixture(12, 1, []byte{'x'})
	for _, b := range [][]byte{raw, rle} {
		if !CheckZstdSingleFrame(b, 12) {
			t.Fatal("valid framing rejected")
		}
	}
	for name, b := range map[string][]byte{"trailing": append(bytes.Clone(rle), 0), "second-frame": append(bytes.Clone(rle), rle...), "truncated": rle[:len(rle)-1], "reserved-block": singleFrameFixture(12, 3, []byte{'x'}), "no-last": func() []byte { b := bytes.Clone(rle); b[6] &^= 1; return b }(), "incorrect-output": func() []byte { b := bytes.Clone(rle); b[6] = byte(11<<3 | 3); return b }(), "oversized-block": func() []byte { b := bytes.Clone(rle); b[8] = 255; return b }()} {
		t.Run(name, func(t *testing.T) {
			if CheckZstdSingleFrame(b, 12) {
				t.Fatal("accepted malformed frame")
			}
		})
	}
	if DefaultCodec != nil {
		for _, b := range [][]byte{raw, rle} {
			dst := make([]byte, 12)
			if !DefaultCodec.Decompress(dst, b) || !bytes.Equal(dst, bytes.Repeat([]byte("x"), 12)) {
				t.Fatal("independent framing fixture failed decode")
			}
		}
	}
}
func FuzzNX2ZstdSingleFrame(f *testing.F) {
	f.Add(singleFrameFixture(12, 1, []byte{'x'}), uint32(12))
	f.Add(singleFrameFixture(12, 0, bytes.Repeat([]byte("x"), 12)), uint32(12))
	f.Fuzz(func(t *testing.T, b []byte, n uint32) {
		if CheckZstdSingleFrame(b, n) {
			if !CheckZstdFrame(b, n) || CheckZstdSingleFrame(append(bytes.Clone(b), 0), n) {
				t.Fatal("invalid frame accepted")
			}
		}
	})
}
