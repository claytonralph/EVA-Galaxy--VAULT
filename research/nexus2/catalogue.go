//go:build go1.27

package nexus2

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// Entry is one catalogue entry (specification §7.2). Directories carry no size.
type Entry struct {
	Kind    byte
	Path    string
	Size    uint64   // logical bytes (file)
	Encoded uint64   // exact data-section bytes of this file: Σ(9 + encoded block)
	Digest  [32]byte // SHA-256 of the logical file content (file)
}

// Catalogue is the encrypted logical metadata (specification §7).
type Catalogue struct {
	NamePolicy, Pad, Compress byte
	M                         uint32 // metadata chunk count
	Entries                   []Entry
	Logical                   uint64 // Σ Size
	Data                      uint64 // D = Σ Encoded
}

func blocksOf(size uint64) uint64 { return (size + BlockLogical - 1) / BlockLogical }

// Validate applies every catalogue rule except the M/N equations. It is used
// identically by the planner (before sealing) and the reader (before staging).
func (c *Catalogue) Validate() bool {
	if c.NamePolicy != NamePolicyV1 || (c.Pad != PadNone && c.Pad != PadPadme) ||
		(c.Compress != CompressNone && c.Compress != CompressZstd) || len(c.Entries) > MaxEntries {
		return false
	}
	exact := make(map[string]bool, len(c.Entries)) // exact path -> is directory
	keys := make(map[string]struct{}, len(c.Entries))
	var logical, data uint64
	prev := ""
	for i := range c.Entries {
		e := &c.Entries[i]
		if (e.Kind != KindDirectory && e.Kind != KindFile) || !ValidPath(e.Path) || (i > 0 && e.Path <= prev) {
			return false
		}
		prev = e.Path
		k := CollisionKey(e.Path)
		if _, dup := keys[k]; dup {
			return false
		}
		keys[k] = struct{}{}
		if j := strings.LastIndexByte(e.Path, '/'); j >= 0 {
			if isDir, ok := exact[e.Path[:j]]; !ok || !isDir {
				return false
			}
		}
		exact[e.Path] = e.Kind == KindDirectory
		if e.Kind == KindDirectory {
			if e.Size != 0 || e.Encoded != 0 || e.Digest != ([32]byte{}) {
				return false
			}
			continue
		}
		k64 := blocksOf(e.Size)
		minEnc, maxEnc := k64*BlockHeader+e.Size, k64*BlockHeader+e.Size // raw
		if c.Compress == CompressZstd {
			minEnc = k64 * (BlockHeader + 1)
		}
		if e.Size > 1<<62 || e.Encoded < minEnc || e.Encoded > maxEnc {
			return false
		}
		if logical+e.Size < logical || data+e.Encoded < data {
			return false
		}
		logical += e.Size
		data += e.Encoded
	}
	return logical == c.Logical && data == c.Data
}

// Encode returns the canonical catalogue bytes with c.M filled in (§7.1).
func (c *Catalogue) Encode() []byte {
	b := []byte(catalogueMagic)
	b = append(b, CatalogueV1, c.NamePolicy, c.Pad, c.Compress)
	b = binary.BigEndian.AppendUint32(b, c.M)
	b = binary.BigEndian.AppendUint32(b, uint32(len(c.Entries)))
	b = binary.BigEndian.AppendUint64(b, c.Logical)
	b = binary.BigEndian.AppendUint64(b, c.Data)
	lenAt := len(b)
	b = binary.BigEndian.AppendUint32(b, 0)
	for i := range c.Entries {
		e := &c.Entries[i]
		b = append(b, e.Kind, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(len(e.Path)))
		b = append(b, e.Path...)
		if e.Kind == KindFile {
			b = binary.BigEndian.AppendUint64(b, e.Size)
			b = binary.BigEndian.AppendUint64(b, e.Encoded)
			b = append(b, e.Digest[:]...)
		}
	}
	binary.BigEndian.PutUint32(b[lenAt:], uint32(len(b)))
	return b
}

// catalogueHead is the fixed prefix, readable from metadata chunk 0 alone.
type catalogueHead struct {
	m, entries, length uint32
}

func parseHead(b []byte) (catalogueHead, bool) {
	var h catalogueHead
	if len(b) < catalogueFixed || !bytes.Equal(b[:8], []byte(catalogueMagic)) || b[8] != CatalogueV1 {
		return h, false
	}
	h.m = binary.BigEndian.Uint32(b[12:16])
	h.entries = binary.BigEndian.Uint32(b[16:20])
	h.length = binary.BigEndian.Uint32(b[36:40])
	if h.m == 0 || h.m > MaxMetaChunks || h.entries > MaxEntries || h.length < catalogueFixed ||
		uint64(h.length) > uint64(h.m)*ChunkBytes || uint64(h.length) <= uint64(h.m-1)*ChunkBytes {
		return h, false
	}
	return h, true
}

// ParseCatalogue parses exactly one canonical catalogue occupying the whole
// metadata section sec (M chunks of plaintext): the bytes after the declared
// catalogue length must all be zero. It allocates at most len(sec).
func ParseCatalogue(sec []byte) (*Catalogue, bool) {
	h, ok := parseHead(sec)
	if !ok || uint64(len(sec)) != uint64(h.m)*ChunkBytes {
		return nil, false
	}
	for _, z := range sec[h.length:] {
		if z != 0 {
			return nil, false
		}
	}
	b := sec[:h.length]
	c := &Catalogue{NamePolicy: b[9], Pad: b[10], Compress: b[11], M: h.m,
		Logical: binary.BigEndian.Uint64(b[20:28]), Data: binary.BigEndian.Uint64(b[28:36])}
	c.Entries = make([]Entry, 0, min(int(h.entries), len(b)/5))
	off := catalogueFixed
	for i := uint32(0); i < h.entries; i++ {
		if len(b)-off < 4 {
			return nil, false
		}
		kind, flags, n := b[off], b[off+1], int(binary.BigEndian.Uint16(b[off+2:]))
		off += 4
		if flags != 0 || n == 0 || n > MaxPathBytes || len(b)-off < n {
			return nil, false
		}
		e := Entry{Kind: kind, Path: string(b[off : off+n])}
		off += n
		if kind == KindFile {
			if len(b)-off < 48 {
				return nil, false
			}
			e.Size = binary.BigEndian.Uint64(b[off:])
			e.Encoded = binary.BigEndian.Uint64(b[off+8:])
			copy(e.Digest[:], b[off+16:off+48])
			off += 48
		} else if kind != KindDirectory {
			return nil, false
		}
		c.Entries = append(c.Entries, e)
	}
	if off != len(b) || !c.Validate() {
		return nil, false
	}
	return c, true
}
