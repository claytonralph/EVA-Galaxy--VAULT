package monolith

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// Synthetic test key and indexed nonce only. Not a proposed product schedule.
func testAEAD(t testing.TB) cipher.AEAD {
	t.Helper()
	key := sha256.Sum256([]byte("public monolith lab fixture"))
	b, e := aes.NewCipher(key[:])
	if e != nil {
		t.Fatal(e)
	}
	a, e := cipher.NewGCM(b)
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func nonce(i uint64) []byte { n := make([]byte, 12); binary.BigEndian.PutUint64(n[4:], i); return n }
func fixture(t testing.TB, hh [32]byte, kinds []byte) ([]byte, Limits, Authenticate) {
	a := testAEAD(t)
	var b bytes.Buffer
	for i, k := range kinds {
		plain := []byte{k, 42}
		p := Prefix(uint64(i), uint32(len(plain)+a.Overhead()))
		b.Write(p[:])
		b.Write(a.Seal(nil, nonce(uint64(i)), plain, AAD(hh, p)))
	}
	verify := func(i uint64, aad, ct []byte) (bool, error) {
		p, e := a.Open(nil, nonce(i), ct, aad)
		if e != nil || len(p) != 2 || p[0] > 1 {
			return false, ErrFrame
		}
		return p[0] == 1, nil
	}
	return b.Bytes(), Limits{uint64(len(kinds)), uint64(b.Len())}, verify
}
func TestValidAndMutations(t *testing.T) {
	hh := sha256.Sum256([]byte("header A"))
	raw, l, check := fixture(t, hh, []byte{0, 0, 1})
	frame := len(raw) / 3
	if e := Validate(bytes.NewReader(raw), hh, l, check); e != nil {
		t.Fatal(e)
	}
	tests := map[string]func([]byte) ([]byte, Limits, [32]byte){
		"wrong HH": func(b []byte) ([]byte, Limits, [32]byte) { return b, l, sha256.Sum256([]byte("header B")) },
		"reordered": func(b []byte) ([]byte, Limits, [32]byte) {
			return append(append(append([]byte{}, b[frame:2*frame]...), b[:frame]...), b[2*frame:]...), l, hh
		},
		"duplicate":        func(b []byte) ([]byte, Limits, [32]byte) { copy(b[frame:2*frame], b[:frame]); return b, l, hh },
		"changed sequence": func(b []byte) ([]byte, Limits, [32]byte) { b[7] ^= 1; return b, l, hh },
		"oversize": func(b []byte) ([]byte, Limits, [32]byte) {
			binary.BigEndian.PutUint32(b[8:12], MaxCiphertext+1)
			return b, l, hh
		},
		"changed ciphertext": func(b []byte) ([]byte, Limits, [32]byte) { b[PrefixSize] ^= 1; return b, l, hh },
		"trailing":           func(b []byte) ([]byte, Limits, [32]byte) { return append(b, 0), l, hh },
		"short budget":       func(b []byte) ([]byte, Limits, [32]byte) { return b, Limits{l.Records, l.CipherBytes - 1}, hh },
		"long budget":        func(b []byte) ([]byte, Limits, [32]byte) { return b, Limits{l.Records, l.CipherBytes + 1}, hh },
		"zero count":         func(b []byte) ([]byte, Limits, [32]byte) { return b, Limits{0, l.CipherBytes}, hh },
		"over count":         func(b []byte) ([]byte, Limits, [32]byte) { return b, Limits{MaxRecords + 1, l.CipherBytes}, hh },
	}
	for name, mut := range tests {
		t.Run(name, func(t *testing.T) {
			b, ll, h := mut(append([]byte{}, raw...))
			if !errors.Is(Validate(bytes.NewReader(b), h, ll, check), ErrFrame) {
				t.Fatal("accepted mutation")
			}
		})
	}
	for i := 0; i < len(raw); i++ {
		if Validate(bytes.NewReader(raw[:i]), hh, l, check) == nil {
			t.Fatalf("accepted truncation %d", i)
		}
	}
	for _, kinds := range [][]byte{{1, 0, 1}, {0, 0, 0}, {0, 2, 1}} {
		b, ll, c := fixture(t, hh, kinds)
		if Validate(bytes.NewReader(b), hh, ll, c) == nil {
			t.Fatal("accepted invalid grammar")
		}
	}
}

type shortReader struct{ r io.Reader }

func (s shortReader) Read(b []byte) (int, error) {
	if len(b) > 1 {
		b = b[:1]
	}
	return s.r.Read(b)
}

type noProgress struct{}

func (noProgress) Read([]byte) (int, error) { return 0, nil }
func TestReaderBoundaries(t *testing.T) {
	h := sha256.Sum256(nil)
	b, l, c := fixture(t, h, []byte{0, 1})
	if e := Validate(shortReader{bytes.NewReader(b)}, h, l, c); e != nil {
		t.Fatal(e)
	}
	if Validate(noProgress{}, h, l, c) == nil {
		t.Fatal("accepted stalled reader")
	}
}

func FuzzFraming(f *testing.F) {
	h := sha256.Sum256(nil)
	b, l, c := fixture(f, h, []byte{0, 1})
	f.Add(b)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			return
		}
		_ = Validate(bytes.NewReader(b), h, l, c)
	})
}

type failedReader struct{ r io.Reader }

func (s failedReader) Read(b []byte) (int, error) {
	n, _ := s.r.Read(b)
	return n, errors.New("simulated I/O failure")
}
func TestReadFailure(t *testing.T) {
	h := sha256.Sum256(nil)
	b, l, c := fixture(t, h, []byte{0, 1})
	if Validate(failedReader{bytes.NewReader(b)}, h, l, c) == nil {
		t.Fatal("accepted I/O failure")
	}
}

// Generate and authenticate 130 full-sized records lazily, without retaining
// the complete wire stream or publishing plaintext. This exceeds the legacy
// 128-record bound only in the isolated model, not in the existing Core.
type generated struct {
	a        cipher.AEAD
	h        [32]byte
	i, count uint64
	pending  []byte
	plain    []byte
}

func (g *generated) Read(b []byte) (int, error) {
	if len(g.pending) == 0 {
		if g.i == g.count {
			return 0, io.EOF
		}
		g.plain[0] = 0
		if g.i == g.count-1 {
			g.plain[0] = 1
		}
		p := Prefix(g.i, uint32(len(g.plain)+g.a.Overhead()))
		g.pending = append(g.pending[:0], p[:]...)
		g.pending = g.a.Seal(g.pending, nonce(g.i), g.plain, AAD(g.h, p))
		g.i++
	}
	n := copy(b, g.pending)
	g.pending = g.pending[n:]
	return n, nil
}
func TestStreamingBeyondLegacyLimit(t *testing.T) {
	const count = 130
	h := sha256.Sum256([]byte("synthetic large stream"))
	key := sha256.Sum256([]byte("distinct public streaming fixture"))
	block, e := aes.NewCipher(key[:])
	if e != nil {
		t.Fatal(e)
	}
	a, e := cipher.NewGCM(block)
	if e != nil {
		t.Fatal(e)
	}
	g := &generated{a: a, h: h, count: count, plain: make([]byte, MaxCiphertext-TagSize)}
	l := Limits{count, count * (PrefixSize + MaxCiphertext)}
	var buf []byte
	check := func(i uint64, aad, ct []byte) (bool, error) {
		p, e := a.Open(buf[:0], nonce(i), ct, aad)
		if e != nil || len(p) != MaxCiphertext-TagSize || p[0] > 1 {
			return false, ErrFrame
		}
		buf = p
		return p[0] == 1, nil
	}
	if e := Validate(g, h, l, check); e != nil {
		t.Fatal(e)
	}
	t.Logf("authenticated %d records, %d wire bytes", count, l.CipherBytes)
}
