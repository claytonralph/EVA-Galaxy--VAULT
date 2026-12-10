//go:build c1lab && linux && cgo

package compression

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func TestRoundTripPolicies(t *testing.T) {
	ctx := context.Background()
	random := make([]byte, 8192)
	if _, e := rand.Read(random); e != nil {
		t.Fatal(e)
	}
	for _, data := range [][]byte{nil, []byte("short"), bytes.Repeat([]byte("EVA!"), 65536), random, bytes.Repeat([]byte{7}, MaxEntry)} {
		for _, opt := range []Options{{}, {Compress: true}, {Pad: true}, {Compress: true, Pad: true}} {
			w, e := Encode(ctx, data, opt)
			if e != nil {
				t.Fatal(e)
			}
			if opt.Pad && len(w)%Bucket != 0 {
				t.Fatal("wrong padding bucket")
			}
			decoded, e := DecodeAuthenticatedBatch(ctx, [][]byte{w}, LaboratoryLimits())
			if e != nil || !bytes.Equal(data, decoded[0]) {
				t.Fatalf("roundtrip %d %v: %v", len(data), opt, e)
			}
		}
	}
}
func TestCompressionAndFallback(t *testing.T) {
	ctx := context.Background()
	src := bytes.Repeat([]byte("public pattern"), 10000)
	w, e := Encode(ctx, src, Options{Compress: true})
	if e != nil || w[8] != byte(Zstandard) || len(w) >= len(src)/10 {
		t.Fatal("expected real compression", e)
	}
	w, e = Encode(ctx, []byte("x"), Options{Compress: true})
	if e != nil || w[8] != byte(Raw) {
		t.Fatal("expected raw fallback", e)
	}
	t.Logf("system libzstd %s", Version())
}
func TestMalformedEnvelope(t *testing.T) {
	ctx := context.Background()
	base, e := Encode(ctx, bytes.Repeat([]byte("test"), 4096), Options{Compress: true, Pad: true})
	if e != nil {
		t.Fatal(e)
	}
	mutate := func(f func([]byte)) []byte { b := bytes.Clone(base); f(b); return b }
	cases := map[string][]byte{
		"short": base[:HeaderBytes-1], "truncated": base[:len(base)-1], "trailing": append(bytes.Clone(base), 0),
		"magic": mutate(func(b []byte) { b[0] ^= 1 }), "codec": mutate(func(b []byte) { b[8] = 3 }), "flags": mutate(func(b []byte) { b[9] = 2 }), "reserved": mutate(func(b []byte) { b[10] = 1 }),
		"oversize": mutate(func(b []byte) { binary.BigEndian.PutUint64(b[12:20], ^uint64(0)) }), "wrong logical": mutate(func(b []byte) { b[19] ^= 1 }),
		"bad encoded": mutate(func(b []byte) { binary.BigEndian.PutUint64(b[20:28], ^uint64(0)) }), "bad pad": mutate(func(b []byte) { b[31] ^= 1 }), "nonzero pad": mutate(func(b []byte) { b[len(b)-1] = 1 }), "bad frame": mutate(func(b []byte) { b[HeaderBytes] ^= 1 }),
	}
	for name, w := range cases {
		t.Run(name, func(t *testing.T) {
			got, e := DecodeAuthenticatedBatch(ctx, [][]byte{base, w}, LaboratoryLimits())
			if e == nil || got != nil {
				t.Fatal("accepted malformed or partial output")
			}
		})
	}
}
func TestRejectConcatenatedAndSkippableFrames(t *testing.T) {
	ctx := context.Background()
	w, e := Encode(ctx, bytes.Repeat([]byte("abc"), 10000), Options{Compress: true})
	if e != nil {
		t.Fatal(e)
	}
	f := w[HeaderBytes:]
	for _, tail := range [][]byte{f, {0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}, {0}} {
		b := append(bytes.Clone(w), tail...)
		binary.BigEndian.PutUint64(b[20:28], uint64(len(b)-HeaderBytes))
		if got, e := DecodeAuthenticatedBatch(ctx, [][]byte{b}, LaboratoryLimits()); e == nil || got != nil {
			t.Fatal("accepted extra frame or trailing data")
		}
	}
}
func TestAggregateAndCancellation(t *testing.T) {
	ctx := context.Background()
	w, e := Encode(ctx, bytes.Repeat([]byte{1}, 4096), Options{Compress: true})
	if e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*Limits){func(l *Limits) { l.Entries = 1 }, func(l *Limits) { l.EntryBytes = 4095 }, func(l *Limits) { l.LogicalBytes = 8191 }, func(l *Limits) { l.WireBytes = uint64(len(w)*2 - 1) }, func(l *Limits) { l.WorkBytes = uint64(8192 + len(w)*2 - 1) }, func(l *Limits) { l.EntryBytes = MaxEntry + 1 }} {
		lim := LaboratoryLimits()
		change(&lim)
		if got, e := DecodeAuthenticatedBatch(ctx, [][]byte{w, w}, lim); e == nil || got != nil {
			t.Fatal("accepted exceeded budget")
		}
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if got, e := DecodeAuthenticatedBatch(c, [][]byte{w}, LaboratoryLimits()); e == nil || got != nil {
		t.Fatal("accepted cancelled decode")
	}
	if got, e := Encode(c, nil, Options{}); e == nil || got != nil {
		t.Fatal("accepted cancelled encode")
	}
	if _, e := Encode(ctx, make([]byte, MaxEntry+1), Options{}); e == nil {
		t.Fatal("accepted oversized entry")
	}
}
func FuzzDecode(f *testing.F) {
	ctx := context.Background()
	for _, o := range []Options{{}, {Compress: true}, {Compress: true, Pad: true}} {
		w, e := Encode(ctx, bytes.Repeat([]byte("test"), 1024), o)
		if e != nil {
			f.Fatal(e)
		}
		f.Add(w)
	}
	f.Add([]byte("bad"))
	f.Fuzz(func(t *testing.T, b []byte) {
		lim := LaboratoryLimits()
		lim.EntryBytes = 64 << 10
		lim.LogicalBytes = 64 << 10
		lim.WireBytes = 128 << 10
		lim.WorkBytes = 192 << 10
		out, e := DecodeAuthenticatedBatch(ctx, [][]byte{b}, lim)
		if e == nil && (len(out) != 1 || len(out[0]) > int(lim.EntryBytes)) {
			t.Fatal("budget violation")
		}
		if e != nil && out != nil {
			t.Fatal("partial output")
		}
	})
}

// Construct complete small RLE frames to exercise header-policy admission
// independently of the encoder, including explicit large windows/dictionaries.
func TestFrameHeaderAdmission(t *testing.T) {
	ctx := context.Background()
	mk := func(descriptor, window byte, fields []byte) []byte {
		// 4096-byte RLE last block: (size<<3)|(RLE<<1)|last.
		raw := []byte{0x28, 0xb5, 0x2f, 0xfd, descriptor, window}
		raw = append(raw, fields...)
		raw = append(raw, 0x03, 0x80, 0x00, 0x41)
		w := make([]byte, HeaderBytes+len(raw))
		copy(w, magic)
		w[8] = byte(Zstandard)
		binary.BigEndian.PutUint64(w[12:20], 4096)
		binary.BigEndian.PutUint64(w[20:28], uint64(len(raw)))
		copy(w[HeaderBytes:], raw)
		return w
	}
	// Frame content size flag 2, four-byte little-endian size. Window 4 KiB.
	valid := mk(0x80, 0x10, []byte{0x00, 0x10, 0x00, 0x00})
	out, e := DecodeAuthenticatedBatch(ctx, [][]byte{valid}, LaboratoryLimits())
	if e != nil || !bytes.Equal(out[0], bytes.Repeat([]byte{0x41}, 4096)) {
		t.Fatal("valid independent RLE frame rejected", e)
	}
	for name, w := range map[string][]byte{
		"oversized-window":     mk(0x80, 0x70, []byte{0x00, 0x10, 0x00, 0x00}),
		"dictionary-id":        mk(0x81, 0x10, []byte{1, 0x00, 0x10, 0x00, 0x00}),
		"unknown-content-size": mk(0x00, 0x10, nil),
	} {
		t.Run(name, func(t *testing.T) {
			if o, e := DecodeAuthenticatedBatch(ctx, [][]byte{w}, LaboratoryLimits()); e == nil || o != nil {
				t.Fatal("accepted disallowed frame header")
			}
		})
	}
}
