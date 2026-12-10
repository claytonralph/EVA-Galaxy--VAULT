//go:build go1.27 && nx2portable

package nexus2

import (
	"github.com/klauspost/compress/zstd"
	"sync"
)

// portableZstd is an opt-in laboratory adapter, not production authorisation.
// A single worker and bounded decoder prevent per-call worker multiplication.
// The independent framing preflight remains authoritative before decoding.
type portableZstd struct {
	mu  sync.Mutex
	enc *zstd.Encoder
	dec *zstd.Decoder
}

func init() {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(false), zstd.WithWindowSize(ZstdWindowMax), zstd.WithSingleSegment(true), zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(3)))
	if err != nil {
		panic(err)
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(ZstdWindowMax), zstd.WithDecoderMaxMemory(BlockLogical), zstd.WithDecodeAllCapLimit(true))
	if err != nil {
		enc.Close()
		panic(err)
	}
	DefaultCodec = &portableZstd{enc: enc, dec: dec}
}
func (*portableZstd) Name() string {
	return "klauspost/compress v1.20.2 (pure Go laboratory, level 3 mapping)"
}
func (c *portableZstd) Compress(src []byte) ([]byte, bool) {
	if len(src) == 0 || len(src) > BlockLogical {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	frame := c.enc.EncodeAll(src, nil)
	if len(frame) >= len(src) || !CheckZstdSingleFrame(frame, uint32(len(src))) {
		return nil, false
	}
	return frame, true
}
func (c *portableZstd) Decompress(dst, frame []byte) bool {
	if len(dst) == 0 || len(dst) > BlockLogical || !CheckZstdSingleFrame(frame, uint32(len(dst))) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out, err := c.dec.DecodeAll(frame, dst[:0:len(dst)])
	return err == nil && len(out) == len(dst) && &out[0] == &dst[0]
}
