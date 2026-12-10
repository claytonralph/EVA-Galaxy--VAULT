package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"testing"
)

func contentFixture(entries []ContentEntry) []byte {
	b := binary.BigEndian.AppendUint32([]byte("NMX2"), uint32(len(entries)))
	for _, e := range entries {
		k := byte(0)
		if e.Directory {
			k = 1
		}
		b = binary.BigEndian.AppendUint16(append(b, k), uint16(len(e.Path)))
		b = binary.BigEndian.AppendUint64(b, e.Bytes)
		b = append(b, e.Digest[:]...)
		b = append(b, e.Path...)
	}
	return b
}

func TestContentMapping(t *testing.T) {
	ctx := context.Background()
	e := []ContentEntry{
		{PlannedEntry{Entry{"dir", true}, 0}, [32]byte{}},
		{PlannedEntry{Entry{"dir/a", false}, 3}, sha256.Sum256([]byte("abc"))},
		{PlannedEntry{Entry{"empty", false}, 0}, sha256.Sum256(nil)},
		{PlannedEntry{Entry{"b", false}, 4}, sha256.Sum256([]byte("defg"))},
	}
	budget := RestoreBudget{4, 7, 4}
	data := contentFixture(e)
	got, err := DecodeLabContentManifest(ctx, bytes.NewReader(data), budget)
	if err != nil || !reflect.DeepEqual(got, e) {
		t.Fatal("decode", err)
	}
	for i := range data {
		if v, err := DecodeLabContentManifest(ctx, bytes.NewReader(data[:i]), budget); v != nil || err == nil {
			t.Fatalf("prefix %d", i)
		}
	}
	t.Logf("%d truncated prefixes rejected", len(data))
	for _, tc := range []struct {
		name   string
		chunks []string
		ok     bool
	}{
		{"single chunk", []string{"abcdefg"}, true}, {"cross boundaries", []string{"a", "bcde", "fg"}, true},
		{"missing bytes", []string{"abcdef"}, false}, {"extra bytes", []string{"abcdefgh"}, false},
		{"wrong file bytes", []string{"abXdefg"}, false}, {"swapped files", []string{"defgabc"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewLabContentCheck(ctx, e, budget)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range tc.chunks {
				if c.Consume([]byte(p)) != nil {
					break
				}
			}
			if (c.Finish() == nil) != tc.ok {
				t.Fatal("mapping decision")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		modify func([]ContentEntry)
	}{
		{"directory digest", func(x []ContentEntry) { x[0].Digest[0] = 1 }},
		{"directory length", func(x []ContentEntry) { x[0].Bytes = 1 }},
		{"empty digest", func(x []ContentEntry) { x[2].Digest = [32]byte{} }},
		{"wrong path", func(x []ContentEntry) { x[1].Path = "../x" }},
		{"size budget", func(x []ContentEntry) { x[1].Bytes = 5 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := append([]ContentEntry(nil), e...)
			tc.modify(x)
			if v, err := DecodeLabContentManifest(ctx, bytes.NewReader(contentFixture(x)), budget); v != nil || err == nil {
				t.Fatal("bad metadata accepted")
			}
		})
	}
	if v, err := DecodeLabContentManifest(ctx, bytes.NewReader(append(data, 0)), budget); v != nil || err == nil {
		t.Fatal("trailing metadata")
	}
}
