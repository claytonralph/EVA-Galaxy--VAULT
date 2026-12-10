//go:build go1.27 && ((nx2zstd && cgo) || nx2portable)

package nexus2

import (
	"bytes"
	"testing"
)

func FuzzNX2ZstdDecoder(f *testing.F) {
	for _, n := range []int{32, 512, 65536, BlockLogical} {
		b := bytes.Repeat([]byte("a"), n)
		if frame, ok := DefaultCodec.Compress(b); ok {
			f.Add(frame, uint32(n))
		}
	}
	f.Fuzz(func(t *testing.T, frame []byte, n uint32) {
		if n == 0 || n > BlockLogical || len(frame) > BlockLogical {
			return
		}
		dst := make([]byte, n)
		if DefaultCodec.Decompress(dst, frame) && !CheckZstdFrame(frame, n) {
			t.Fatal("accepted out-of-profile frame")
		}
	})
}
