//go:build go1.27 && ((nx2zstd && cgo) || nx2portable)

package nexus2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestZstdRoundTripAllModes(t *testing.T) {
	if DefaultCodec == nil {
		t.Fatal("nx2zstd build without codec")
	}
	t.Log("codec:", DefaultCodec.Name())
	for _, f := range modeFixtures(t) {
		src := fixtureSource()
		raw, _, _ := build(t, f, src, Options{})
		comp, plan, _ := build(t, f, src, Options{Compress: true, Codec: DefaultCodec})
		if len(comp) >= len(raw) || plan.Cat.Compress != CompressZstd {
			t.Fatal("compression had no effect", len(comp), len(raw))
		}
		st := newMemStage()
		if _, err := extractBytes(t, context.Background(), comp, f.open, f.mode, DefaultCodec, st); err != nil {
			t.Fatal(f.mode, err)
		}
		sameContent(t, src, st)
		// A reader without the codec refuses before staging any file data.
		st2 := newMemStage()
		if _, err := extractBytes(t, context.Background(), comp, f.open, f.mode, nil, st2); !errors.Is(err, ErrCodec) || len(st2.files) != 0 {
			t.Fatal("codec-less reader", err)
		}
	}
}

func TestZstdIncompressibleStaysRaw(t *testing.T) {
	f := modeFixtures(t)[1]
	src := &memSource{files: map[string][]byte{"r.bin": pattern(3*BlockLogical, 1)}}
	_, plan, _ := build(t, f, src, Options{Compress: true, Codec: DefaultCodec})
	if plan.Cat.Entries[0].Encoded != 3*BlockHeader+3*BlockLogical {
		t.Fatal("incompressible block not stored raw")
	}
}

// Forged zstd blocks under valid keys and a valid signature.
func TestZstdForgedBlocksRejected(t *testing.T) {
	f := modeFixtures(t)[1]
	text := bytes.Repeat([]byte("zstd forged block test "), 2000) // 46000 bytes
	src := &memSource{files: map[string][]byte{"z.txt": text}}
	archive, plan, _ := build(t, f, src, Options{Compress: true, Codec: DefaultCodec})
	fg := newForger(t, archive, f)
	n := fg.h.ChunkCount
	frame, ok := DefaultCodec.Compress(text)
	if !ok {
		t.Fatal("not compressible")
	}
	dg := sha256.Sum256(text)
	mk := func(body []byte, logical uint32) []byte {
		d := block(CodecZstd, logical, body)
		c := &Catalogue{NamePolicy: NamePolicyV1, Compress: CompressZstd, Entries: []Entry{{Kind: KindFile, Path: "z.txt",
			Size: uint64(logical), Encoded: uint64(len(d)), Digest: dg}}, Logical: uint64(logical), Data: uint64(len(d))}
		p, m := stream(t, c, d, n)
		return fg.seal(t, p, m)
	}
	if _, err := extractBytes(t, context.Background(), mk(frame, uint32(len(text))), f.open, f.mode, DefaultCodec, newMemStage()); err != nil {
		t.Fatal("baseline", err, plan.N)
	}
	other, _ := DefaultCodec.Compress(bytes.Repeat([]byte("different content!! "), 2300))
	for name, a := range map[string][]byte{
		"two frames":      mk(append(bytes.Clone(frame), frame...), uint32(len(text))),
		"trailing byte":   mk(append(bytes.Clone(frame), 0), uint32(len(text))),
		"truncated frame": mk(frame[:len(frame)-3], uint32(len(text))),
		"corrupt body":    mk(func() []byte { b := bytes.Clone(frame); b[len(b)/2] ^= 0xff; return b }(), uint32(len(text))),
		"other content":   mk(other, uint32(len(text))),
	} {
		st := newMemStage()
		if _, err := extractBytes(t, context.Background(), a, f.open, f.mode, DefaultCodec, st); !errors.Is(err, ErrContent) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Raw codec decode directly: exact-length and single-frame rules.
	dst := make([]byte, len(text))
	if !DefaultCodec.Decompress(dst, frame) || !bytes.Equal(dst, text) {
		t.Fatal("decode")
	}
	if DefaultCodec.Decompress(make([]byte, len(text)-1), frame) || DefaultCodec.Decompress(make([]byte, len(text)+1), frame) {
		t.Fatal("output length not exact")
	}
}
