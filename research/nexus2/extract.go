//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"slices"
)

// Stage receives validated logical content. It must never publish, follow
// links, or overwrite; it owns all of its storage (specification §11).
// Write data is borrowed until Write returns.
type Stage interface {
	Directory(path string) error
	BeginFile(path string, size uint64) error
	Write(p []byte) error
	EndFile() error
	Abort() error
}

// Summary is returned only after the complete archive has been verified.
type Summary struct {
	Entries, Files int
	Logical        uint64
	Catalogue      *Catalogue
}

// chunkReader decrypts the chunk stream in order and re-hashes the ciphertext.
type chunkReader struct {
	ctx    context.Context
	r      io.Reader
	cc     *chunkCipher
	next   uint64
	ct, pt []byte
	digest hash.Hash
}

func (c *chunkReader) chunk() ([]byte, error) {
	if c.ctx.Err() != nil {
		return nil, ErrCancelled
	}
	if c.next >= uint64(c.cc.n) {
		return nil, ErrContent
	}
	if _, err := io.ReadFull(c.r, c.ct); err != nil {
		return nil, ErrContent // the file changed since the public pass
	}
	c.digest.Write(c.ct)
	pt, err := c.cc.open(c.pt[:0], c.next, c.ct)
	if err != nil {
		return nil, ErrContent
	}
	c.next++
	return pt, nil
}

// dataStream is a byte reader over the data section.
type dataStream struct {
	c    *chunkReader
	cur  []byte
	pos  int
	errv error
}

func (d *dataStream) Read(p []byte) (int, error) {
	if d.errv != nil {
		return 0, d.errv
	}
	if d.pos == len(d.cur) {
		if d.c.next == uint64(d.c.cc.n) {
			return 0, io.EOF
		}
		b, err := d.c.chunk()
		if err != nil {
			d.errv = err
			return 0, err
		}
		d.cur, d.pos = b, 0
	}
	n := copy(p, d.cur[d.pos:])
	d.pos += n
	return n, nil
}

func (d *dataStream) full(p []byte) error {
	if _, err := io.ReadFull(d, p); err != nil {
		if d.errv != nil {
			return d.errv
		}
		return ErrContent
	}
	return nil
}

// Extract is the decrypt pass (specification §10.3). r must start at offset
// 0 of the same stable file that produced ins. On success every chunk has
// been authenticated, the catalogue and every block validated, every file
// digest matched, all padding verified zero, the stream digest recomputed and
// the signature re-verified: only then may the caller publish the stage. On
// any failure stage.Abort is called and the error class is returned.
//
// admit is called exactly once, after the complete catalogue has been
// authenticated and validated and before any logical data is decoded. It
// applies quotas (logical bytes, entries, disk), records the journal intent
// with the now-known exact charge, and creates the Stage. No staging exists
// before admit returns.
func Extract(ctx context.Context, r io.Reader, ins *Inspection, keys Keys, codec Codec, admit func(*Catalogue) (Stage, error)) (sum Summary, err error) {
	var stage Stage
	ok := false
	defer func() {
		if !ok {
			sum = Summary{}
			if ctx != nil && ctx.Err() != nil && !errors.Is(err, ErrStage) {
				err = ErrCancelled
			}
			if stage != nil {
				if aerr := stage.Abort(); aerr != nil {
					err = errors.Join(err, ErrStage, aerr)
				}
			}
		}
	}()
	if ctx == nil || r == nil || ins == nil || admit == nil || len(keys.Meta) != 32 || len(keys.Data) != 32 {
		return sum, ErrContent
	}
	if ctx.Err() != nil {
		return sum, ErrCancelled
	}
	ins, valid := ins.snapshot()
	if !valid {
		return sum, ErrContent
	}
	core, _, err := readHead(r)
	if err != nil || !bytes.Equal(core, ins.Core) {
		return sum, ErrContent // not the inspected file
	}
	cr := &chunkReader{ctx: ctx, r: r, cc: newChunkCipher(keys, ins.HH, ins.N), ct: make([]byte, ChunkWire),
		pt: make([]byte, 0, ChunkBytes), digest: sha256.New()}
	cr.digest.Write([]byte(streamLabel))

	// Metadata section: chunk 0 gives M; the full section is parsed before staging.
	first, err := cr.chunk()
	if err != nil {
		return sum, err
	}
	head, okHead := parseHead(first)
	if !okHead || head.m >= ins.N {
		return sum, ErrContent
	}
	cr.cc.m = head.m
	sec := make([]byte, 0, int(head.m)*ChunkBytes)
	sec = append(sec, first...)
	for i := uint32(1); i < head.m; i++ {
		b, err := cr.chunk()
		if err != nil {
			return sum, err
		}
		sec = append(sec, b...)
	}
	cat, okCat := ParseCatalogue(sec)
	clear(sec)
	if !okCat {
		return sum, ErrContent
	}
	if n, ok := chunkCount(cat.M, cat.Data, cat.Pad); !ok || n != uint64(ins.N) {
		return sum, ErrContent // non-canonical chunk count or padding
	}
	if cat.Compress == CompressZstd && codec == nil {
		return sum, ErrCodec
	}
	if ctx.Err() != nil {
		return sum, ErrCancelled
	}
	// Admission sees a detached view, never the authenticated extraction state.
	view := *cat
	view.Entries = slices.Clone(cat.Entries)
	if stage, err = admit(&view); err != nil || stage == nil {
		// A stage returned alongside an error still belongs to this call.
		// Retain it for the deferred Abort rather than abandoning its storage.
		if err == nil || !errors.Is(err, ErrCancelled) {
			err = ErrStage
		}
		return sum, err
	}

	// Reject synchronous alterations, including a changed quota charge or digest.
	// A retained view cannot alter the private catalogue later in the operation.
	if !slices.Equal(view.Entries, cat.Entries) || view.NamePolicy != cat.NamePolicy ||
		view.Pad != cat.Pad || view.Compress != cat.Compress || view.M != cat.M ||
		view.Logical != cat.Logical || view.Data != cat.Data {
		return sum, ErrStage
	}

	// Data section.
	ds := &dataStream{c: cr}
	body := make([]byte, BlockLogical)
	out := make([]byte, BlockLogical)
	defer clear(body)
	defer clear(out)
	var hb [BlockHeader]byte
	for i := range cat.Entries {
		e := &cat.Entries[i]
		if ctx.Err() != nil {
			return sum, ErrCancelled
		}
		if e.Kind == KindDirectory {
			if stage.Directory(e.Path) != nil {
				return sum, ErrStage
			}
			continue
		}
		if stage.BeginFile(e.Path, e.Size) != nil {
			return sum, ErrStage
		}
		h := sha256.New()
		var encoded uint64
		for left := e.Size; left > 0; {
			if err := ds.full(hb[:]); err != nil {
				return sum, err
			}
			codecID, logical, enc := hb[0], binary.BigEndian.Uint32(hb[1:]), binary.BigEndian.Uint32(hb[5:])
			if uint64(logical) != min(left, BlockLogical) {
				return sum, ErrContent // non-canonical block split
			}
			encoded += BlockHeader + uint64(enc)
			if encoded > e.Encoded {
				return sum, ErrContent
			}
			var plain []byte
			switch codecID {
			case CodecRaw:
				if enc != logical {
					return sum, ErrContent
				}
				if err := ds.full(out[:logical]); err != nil {
					return sum, err
				}
				plain = out[:logical]
			case CodecZstd:
				if cat.Compress != CompressZstd || enc == 0 || enc >= logical {
					return sum, ErrContent
				}
				if err := ds.full(body[:enc]); err != nil {
					return sum, err
				}
				if !CheckZstdSingleFrame(body[:enc], logical) || !codec.Decompress(out[:logical], body[:enc]) {
					return sum, ErrContent
				}
				plain = out[:logical]
			default:
				return sum, ErrContent
			}
			h.Write(plain)
			if stage.Write(plain) != nil {
				return sum, ErrStage
			}
			left -= uint64(logical)
		}
		var got [32]byte
		h.Sum(got[:0])
		if encoded != e.Encoded || got != e.Digest {
			return sum, ErrContent
		}
		if stage.EndFile() != nil {
			return sum, ErrStage
		}
		sum.Files++
	}
	// Remaining data-section bytes are padding and must be zero.
	for {
		n, rerr := ds.Read(body)
		for _, z := range body[:n] {
			if z != 0 {
				return sum, ErrContent
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return sum, rerr
		}
	}
	if cr.next != uint64(ins.N) {
		return sum, ErrContent
	}
	// Trailer: identical bytes, recomputed digest, signature re-verified, EOF.
	trailer := make([]byte, TrailerBytes)
	if _, err := io.ReadFull(r, trailer); err != nil || !bytes.Equal(trailer, ins.Trailer) {
		return sum, ErrContent
	}
	if n, err := io.ReadAtLeast(r, hb[:1], 1); n != 0 || err != io.EOF {
		return sum, ErrContent
	}
	var sd [32]byte
	cr.digest.Sum(sd[:0])
	pk, perr := mldsa.NewPublicKey(mldsa.MLDSA65(), trailer[:SignerPublic])
	if sd != ins.StreamDigest || perr != nil ||
		mldsa.Verify(pk, Statement(core, ins.N, sd), trailer[SignerPublic:], &mldsa.Options{Context: SignContext}) != nil {
		return sum, ErrContent
	}
	if ctx.Err() != nil {
		return sum, ErrCancelled
	}
	ok = true
	return Summary{Entries: len(cat.Entries), Files: sum.Files, Logical: cat.Logical, Catalogue: cat}, nil
}
