//go:build go1.27

package nexus2

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Keys are A1's two content keys from Schedule.CapsuleKeys():
//
//	K_chunk = Expand(PRK_FK, "chunk|" ‖ contentCtx)  -> data role
//	K_meta  = Expand(PRK_FK, "meta|"  ‖ contentCtx)  -> metadata role
//
// They are used here ONLY as HKDF pseudorandom keys for per-segment AEAD keys
// (specification §5.2); never directly as AEAD keys.
type Keys struct{ Meta, Data []byte }

// Clear overwrites the key material (best effort; no erasure guarantee).
func (k *Keys) Clear() { clear(k.Meta); clear(k.Data) }

// SegmentKey = HKDF-Expand(K_role, "EGV-NX2-LAB key|" ‖ role ‖ u32 segment, 32).
func SegmentKey(roleKey []byte, role byte, segment uint32) ([]byte, error) {
	if len(roleKey) != 32 || (role != RoleMeta && role != RoleData) {
		return nil, errors.New("nx2: bad role key")
	}
	info := make([]byte, 0, len(keyLabel)+5)
	info = append(info, keyLabel...)
	info = append(info, role)
	info = binary.BigEndian.AppendUint32(info, segment)
	return hkdf.Expand(sha256.New, roleKey, string(info), 32)
}

// Nonce = 0x00000000 ‖ u64 chunk index (big-endian). Unique per key because
// the index is unique within an archive and every key belongs to one archive
// (fresh FK per seal, AM-1) and one (role, segment).
func Nonce(index uint64) [12]byte {
	var n [12]byte
	binary.BigEndian.PutUint64(n[4:], index)
	return n
}

// AAD = "EGV-NX2-LAB chunk|" ‖ HH ‖ u64 index ‖ u32 N ‖ role ‖ final.
// HH is the literal SHA-256 of the complete canonical Core including Commit.
func AAD(hh [32]byte, index uint64, n uint32, role byte, final bool) []byte {
	b := make([]byte, 0, len(aadLabel)+32+8+4+2)
	b = append(b, aadLabel...)
	b = append(b, hh[:]...)
	b = binary.BigEndian.AppendUint64(b, index)
	b = binary.BigEndian.AppendUint32(b, n)
	f := byte(0)
	if final {
		f = 1
	}
	return append(b, role, f)
}

// chunkCipher seals or opens chunk i of an archive with N chunks and M
// metadata chunks. M is unknown to a reader until chunk 0 is opened; chunk 0
// is always a metadata chunk, so m may be 0 only while opening chunk 0.
type chunkCipher struct {
	keys  Keys
	hh    [32]byte
	n, m  uint32
	cache map[[5]byte]cipher.AEAD
}

func newChunkCipher(k Keys, hh [32]byte, n uint32) *chunkCipher {
	return &chunkCipher{keys: k, hh: hh, n: n, cache: make(map[[5]byte]cipher.AEAD)}
}

func (c *chunkCipher) role(i uint64) byte {
	if i == 0 || i < uint64(c.m) {
		return RoleMeta
	}
	return RoleData
}

func (c *chunkCipher) aead(role byte, segment uint32) (cipher.AEAD, error) {
	id := [5]byte{role}
	binary.BigEndian.PutUint32(id[1:], segment)
	if a, ok := c.cache[id]; ok {
		return a, nil
	}
	rk := c.keys.Data
	if role == RoleMeta {
		rk = c.keys.Meta
	}
	k, err := SegmentKey(rk, role, segment)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	blk, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if len(c.cache) > 4 { // at most the current and previous segment are live
		clear(c.cache)
	}
	c.cache[id] = a
	return a, nil
}

func (c *chunkCipher) seal(dst []byte, i uint64, plain []byte) ([]byte, error) {
	if len(plain) != ChunkBytes || i >= uint64(c.n) {
		return nil, errors.New("nx2: seal index")
	}
	r := c.role(i)
	a, err := c.aead(r, uint32(i/SegmentChunks))
	if err != nil {
		return nil, err
	}
	nonce := Nonce(i)
	return a.Seal(dst, nonce[:], plain, AAD(c.hh, i, c.n, r, i == uint64(c.n)-1)), nil
}

func (c *chunkCipher) open(dst []byte, i uint64, ct []byte) ([]byte, error) {
	if len(ct) != ChunkWire || i >= uint64(c.n) {
		return nil, ErrContent
	}
	r := c.role(i)
	a, err := c.aead(r, uint32(i/SegmentChunks))
	if err != nil {
		return nil, ErrContent
	}
	nonce := Nonce(i)
	out, err := a.Open(dst, nonce[:], ct, AAD(c.hh, i, c.n, r, i == uint64(c.n)-1))
	if err != nil {
		return nil, ErrContent
	}
	return out, nil
}
