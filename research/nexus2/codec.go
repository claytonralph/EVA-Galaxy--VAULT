//go:build go1.27

package nexus2

// Codec is the optional Zstandard adapter (specification §9). A nil Codec
// means this build cannot compress, and an archive that contains any
// Zstandard block is rejected with ErrCodec before staging any file data.
type Codec interface {
	// Compress returns one complete Zstandard frame for src, or ok=false when
	// the frame would not be strictly smaller (the block is then stored raw).
	Compress(src []byte) (frame []byte, ok bool)
	// Decompress decodes exactly one frame into dst, which has exactly the
	// declared logical length. It must reject any other output length,
	// trailing bytes, extra frames, or a window above ZstdWindowMax.
	Decompress(dst, frame []byte) bool
	// Name identifies the implementation and version for evidence logs.
	Name() string
}

// DefaultCodec is set by an opt-in nx2zstd or nx2portable laboratory build; nil otherwise.
var DefaultCodec Codec
