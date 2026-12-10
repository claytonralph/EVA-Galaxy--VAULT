//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"slices"
	"sort"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// SourceEntry is one item of an immutable source snapshot.
type SourceEntry struct {
	Path string // EGV-NAME-1 path, '/'-separated
	Dir  bool
	Size uint64 // regular file size at snapshot time
}

// Source is an immutable snapshot. Pass 1 and pass 2 each open every file
// once; any difference between the passes aborts the seal (ErrSource).
type Source interface {
	Entries() ([]SourceEntry, error)
	Open(path string) (io.ReadCloser, error)
}

// Rechecking sources may verify their directory inventory at pass boundaries.
type recheckingSource interface{ Recheck(context.Context) error }

func checkSource(ctx context.Context, src Source) error {
	if s, ok := src.(recheckingSource); ok {
		return s.Recheck(ctx)
	}
	return nil
}

// Options are the creator's content policies (all OFF by default).
type Options struct {
	Compress bool  // Zstandard per block when strictly smaller (requires Codec)
	Pad      bool  // Padmé on the total chunk count
	Codec    Codec // nil: raw only
}

// Plan is the complete result of pass 1: everything that the Core and the
// catalogue commit to, computed before any key exists (specification §6).
type Plan struct {
	Cat       *Catalogue
	catalogue []byte
	N         uint32
	opt       Options
	src       Source
}

// Bytes returns the exact archive length that pass 2 will write for a Core of
// coreLen bytes.
func (p *Plan) Bytes(coreLen int) uint64 {
	return uint64(8+4+coreLen) + uint64(p.N)*ChunkWire + TrailerBytes
}

// validForWrite rechecks the exported plan fields against the private pass-1
// catalogue before any key derivation, disk reservation or output. The caller
// must not mutate a plan concurrently with sealing; this is a consistency
// check, not a concurrency boundary or a new format rule.
func (p *Plan) validForWrite() bool {
	if p == nil || p.Cat == nil || p.src == nil || !p.Cat.Validate() ||
		p.Cat.M == 0 || p.Cat.M > MaxMetaChunks || len(p.catalogue) == 0 ||
		len(p.catalogue) > MaxMetaChunks*ChunkBytes {
		return false
	}
	if p.opt.Compress != (p.Cat.Compress == CompressZstd) ||
		p.opt.Pad != (p.Cat.Pad == PadPadme) || (p.opt.Compress && p.opt.Codec == nil) {
		return false
	}
	if uint64(p.Cat.M) != (uint64(len(p.catalogue))+ChunkBytes-1)/ChunkBytes ||
		!bytes.Equal(p.Cat.Encode(), p.catalogue) {
		return false
	}
	n, ok := chunkCount(p.Cat.M, p.Cat.Data, p.Cat.Pad)
	return ok && n == uint64(p.N) && n >= credential.NX2MinChunkCount && n <= credential.NX2LabMaxChunkCount
}

// snapshotForWrite detaches the admitted catalogue and count before invoking
// external source, codec or writer callbacks. Source and Codec themselves
// remain trusted interfaces with their existing immutable-input contracts.
// This does not make concurrent mutation of the caller's Plan safe.
func (p *Plan) snapshotForWrite() (*Plan, bool) {
	if !p.validForWrite() {
		return nil, false
	}
	c := *p.Cat
	c.Entries = slices.Clone(c.Entries)
	return &Plan{Cat: &c, catalogue: bytes.Clone(p.catalogue), N: p.N, opt: p.opt, src: p.src}, true
}

// encodeBlock returns the canonical encoding of one logical block.
func encodeBlock(opt Options, logical []byte) (codec byte, body []byte) {
	if opt.Compress && opt.Codec != nil {
		if f, ok := opt.Codec.Compress(logical); ok && len(f) < len(logical) && CheckZstdSingleFrame(f, uint32(len(logical))) {
			return CodecZstd, f
		}
	}
	return CodecRaw, logical
}

// fileBlocks reads exactly size bytes then EOF from r, calling emit for every
// canonical block. It returns the SHA-256 of the logical content.
func fileBlocks(ctx context.Context, r io.Reader, size uint64, opt Options, buf []byte, emit func(codec byte, logical, body []byte) error) ([32]byte, error) {
	var sum [32]byte
	h := sha256.New()
	for left := size; left > 0; {
		if ctx.Err() != nil {
			return sum, ErrCancelled
		}
		n := min(left, BlockLogical)
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			if ctx.Err() != nil {
				return sum, ErrCancelled
			}
			return sum, ErrSource
		}
		h.Write(buf[:n])
		c, body := encodeBlock(opt, buf[:n])
		if err := emit(c, buf[:n], body); err != nil {
			return sum, err
		}
		left -= n
	}
	if ctx.Err() != nil {
		return sum, ErrCancelled
	}
	var one [1]byte
	n, err := io.ReadAtLeast(r, one[:], 1)
	if ctx.Err() != nil {
		return sum, ErrCancelled
	}
	if n != 0 || err != io.EOF {
		return sum, ErrSource // grew since the snapshot, or read error
	}
	h.Sum(sum[:0])
	return sum, nil
}

// PlanArchive runs pass 1 (specification §6.2).
func PlanArchive(ctx context.Context, src Source, opt Options) (*Plan, error) {
	if ctx == nil || src == nil || (opt.Compress && opt.Codec == nil) {
		return nil, ErrSource
	}
	if err := checkSource(ctx, src); err != nil {
		return nil, err
	}
	list, err := src.Entries()
	if err != nil || len(list) > MaxEntries {
		return nil, ErrSource
	}
	list = append([]SourceEntry(nil), list...)
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	cat := &Catalogue{NamePolicy: NamePolicyV1}
	if opt.Pad {
		cat.Pad = PadPadme
	}
	if opt.Compress {
		cat.Compress = CompressZstd
	}
	buf := make([]byte, BlockLogical)
	defer clear(buf)
	for _, se := range list {
		e := Entry{Kind: KindDirectory, Path: se.Path}
		if !ValidPath(se.Path) {
			return nil, ErrSource
		}
		if !se.Dir {
			e.Kind, e.Size = KindFile, se.Size
			rc, err := src.Open(se.Path)
			if err != nil {
				return nil, ErrSource
			}
			e.Digest, err = fileBlocks(ctx, rc, se.Size, opt, buf, func(_ byte, _, body []byte) error {
				e.Encoded += BlockHeader + uint64(len(body))
				return nil
			})
			if ce := rc.Close(); err == nil && ce != nil {
				err = ErrSource
			}
			if err != nil {
				return nil, err
			}
			cat.Logical += e.Size
			cat.Data += e.Encoded
		}
		cat.Entries = append(cat.Entries, e)
	}
	if !cat.Validate() {
		return nil, ErrSource
	}
	b := cat.Encode()
	m := (uint64(len(b)) + ChunkBytes - 1) / ChunkBytes
	if m == 0 || m > MaxMetaChunks {
		return nil, ErrSource
	}
	cat.M = uint32(m)
	b = cat.Encode()
	n, ok := chunkCount(cat.M, cat.Data, cat.Pad)
	if !ok || n < credential.NX2MinChunkCount || n > credential.NX2LabMaxChunkCount {
		return nil, ErrSource
	}
	if err := checkSource(ctx, src); err != nil {
		return nil, err
	}
	return &Plan{Cat: cat, catalogue: b, N: uint32(n), opt: opt, src: src}, nil
}
