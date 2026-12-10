package aegis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// A deliberately limited TEST-only acceptance model. Not a public wire format.
// A synthetic transcript is accepted only with the expected header, ordered
// records, authenticated terminal count and digest, and no trailing records.
func TestBoundedFixtureAcceptance(t *testing.T) {
	const maxParts = 8
	const maxTotal = 128
	key := fixtureKey(t)
	header := []byte("TEST-ONLY-AEGIS-v2")
	parts := [][]byte{[]byte("synthetic alpha"), nil, []byte("synthetic beta")}
	ctxFor := func(h []byte, kind byte, index int) []byte {
		digest := sha256.Sum256(h)
		b := append([]byte{kind}, digest[:]...)
		return binary.BigEndian.AppendUint32(b, uint32(index))
	}
	terminal := func(n int, p []byte) []byte {
		b := binary.BigEndian.AppendUint32(nil, uint32(n))
		b = binary.BigEndian.AppendUint64(b, uint64(len(p)))
		h := sha256.Sum256(p)
		return append(b, h[:]...)
	}
	seal := func(p, aad []byte) []byte {
		t.Helper()
		b, err := sealRecord(key, p, aad)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var frames [][]byte
	for i, p := range parts {
		frames = append(frames, seal(p, ctxFor(header, 1, i)))
	}
	want := bytes.Join(parts, nil)
	frames = append(frames, seal(terminal(len(parts), want), ctxFor(header, 2, len(parts))))
	accept := func(ctx context.Context, h []byte, in [][]byte) (bool, []byte) {
		if !bytes.Equal(h, header) || len(in) == 0 || len(in) > maxParts+1 {
			return false, nil
		}
		var staged []byte
		defer func() { clear(staged) }()
		n := len(in) - 1
		for i := 0; i < n; i++ {
			if ctx.Err() != nil || len(in[i]) > maxTotal+recordOverhead {
				return false, nil
			}
			p, err := openRecord(key, in[i], ctxFor(h, 1, i))
			if err != nil || len(p) > maxTotal-len(staged) {
				clear(p)
				return false, nil
			}
			staged = append(staged, p...)
			clear(p)
		}
		if ctx.Err() != nil || len(in[n]) != 44+recordOverhead {
			return false, nil
		}
		p, err := openRecord(key, in[n], ctxFor(h, 2, n))
		if err != nil || !bytes.Equal(p, terminal(n, staged)) || ctx.Err() != nil {
			return false, nil
		}
		return true, bytes.Clone(staged)
	}
	if ok, p := accept(context.Background(), header, frames); !ok || !bytes.Equal(p, want) {
		t.Fatal("complete fixture rejected")
	}
	clone := func() [][]byte { return append([][]byte(nil), frames...) }
	badCount := clone()
	badCount[3] = seal(terminal(4, want), ctxFor(header, 2, 3))
	badLength := clone()
	badLength[3] = seal(terminal(3, append(bytes.Clone(want), 0)), ctxFor(header, 2, 3))
	badDigest := clone()
	altered := bytes.Clone(want)
	altered[0] ^= 1
	badDigest[3] = seal(terminal(3, altered), ctxFor(header, 2, 3))
	corrupt := clone()
	corrupt[1] = bytes.Clone(corrupt[1])
	corrupt[1][0] ^= 1
	large := clone()
	large[0] = seal(make([]byte, maxTotal+1), ctxFor(header, 1, 0))
	aggregate := clone()
	aggregate[0] = seal(make([]byte, maxTotal), ctxFor(header, 1, 0))
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		h    []byte
		in   [][]byte
		ctx  context.Context
	}{
		{"wrong-header", []byte("unknown"), frames, nil},
		{"empty", header, nil, nil},
		{"missing-terminal", header, frames[:3], nil},
		{"wrong-count", header, badCount, nil},
		{"wrong-length", header, badLength, nil},
		{"wrong-digest", header, badDigest, nil},
		{"corruption", header, corrupt, nil},
		{"per-record-budget", header, large, nil},
		{"aggregate-budget", header, aggregate, nil},
		{"count-budget", header, make([][]byte, maxParts+2), nil},
		{"cancelled", header, frames, cancelled},
		{"trailing", header, append(clone(), frames[0]), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.ctx
			if c == nil {
				c = context.Background()
			}
			if ok, p := accept(c, tc.h, tc.in); ok || p != nil {
				t.Fatal("invalid fixture released bytes")
			}
		})
	}
}
