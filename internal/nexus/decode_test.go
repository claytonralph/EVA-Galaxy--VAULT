package nexus

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"reflect"
	"testing"
)

func manifestFixture(entries []Entry) []byte {
	b := binary.BigEndian.AppendUint32([]byte("NMX1"), uint32(len(entries)))
	for _, e := range entries {
		kind := byte(0)
		if e.Directory {
			kind = 1
		}
		b = binary.BigEndian.AppendUint16(append(b, kind), uint16(len(e.Path)))
		b = append(b, e.Path...)
	}
	return b
}

type manifestStall struct{}

func (manifestStall) Read([]byte) (int, error) { return 0, nil }

func TestDecodeLabManifest(t *testing.T) {
	entries := []Entry{{"dir", true}, {"dir/a.txt", false}, {"empty", true}}
	valid := manifestFixture(entries)
	got, err := DecodeLabManifest(context.Background(), bytes.NewReader(valid))
	if err != nil || !reflect.DeepEqual(got, entries) {
		t.Fatal("valid manifest", err)
	}
	for n := 0; n < len(valid); n++ {
		if v, e := DecodeLabManifest(context.Background(), bytes.NewReader(valid[:n])); v != nil || e == nil {
			t.Fatalf("accepted prefix %d", n)
		}
	}
	t.Logf("%d truncated manifest prefixes rejected", len(valid))
	badKind := bytes.Clone(valid)
	badKind[8] = 2
	badVersion := bytes.Clone(valid)
	badVersion[3] = '2'
	badLen := bytes.Clone(valid)
	binary.BigEndian.PutUint16(badLen[9:11], 1025)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"kind", badKind}, {"version", badVersion}, {"length", badLen},
		{"count", binary.BigEndian.AppendUint32([]byte("NMX1"), MaxEntries+1)},
		{"trailing", append(bytes.Clone(valid), 0)},
		{"traversal", manifestFixture([]Entry{{"../outside", false}})},
		{"collision", manifestFixture([]Entry{{"a", false}, {"A", false}})},
		{"no parent", manifestFixture([]Entry{{"a/b", false}})},
		{"zero path", manifestFixture([]Entry{{"", false}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if v, e := DecodeLabManifest(context.Background(), bytes.NewReader(tc.data)); v != nil || e == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
	if v, e := DecodeLabManifest(context.Background(), manifestStall{}); v != nil || e == nil {
		t.Fatal("stalled stream")
	}
	if v, e := DecodeLabManifest(context.Background(), io.MultiReader(bytes.NewReader(valid), manifestStall{})); v != nil || e == nil {
		t.Fatal("unconfirmed EOF")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v, e := DecodeLabManifest(ctx, bytes.NewReader(valid)); v != nil || e == nil {
		t.Fatal("cancelled")
	}
	if v, e := DecodeLabManifest(context.Background(), bytes.NewReader(manifestFixture(nil))); e != nil || len(v) != 0 {
		t.Fatal("empty manifest")
	}
}

func TestDecodeLabManifestScale(t *testing.T) {
	entries := make([]Entry, MaxEntries)
	for i := range entries {
		entries[i] = Entry{Path: fmt.Sprintf("synthetic-%06d", i)}
	}
	if v, e := DecodeLabManifest(context.Background(), bytes.NewReader(manifestFixture(entries))); e != nil || len(v) != MaxEntries {
		t.Fatal("scale", e)
	}
	// Excess aggregate path bytes fail before accepting the next record.
	for i := range entries {
		entries[i] = Entry{Path: fmt.Sprintf("%06d-%0190d", i, i)}
	}
	if v, e := DecodeLabManifest(context.Background(), bytes.NewReader(manifestFixture(entries))); v != nil || e == nil {
		t.Fatal("metadata budget")
	}
}

func FuzzDecodeLabManifest(f *testing.F) {
	f.Add(manifestFixture([]Entry{{"dir", true}, {"dir/file", false}}))
	f.Add(manifestFixture(nil))
	f.Add([]byte("NMX1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		v, err := DecodeLabManifest(context.Background(), bytes.NewReader(data))
		if err != nil {
			if v != nil {
				t.Fatal("partial output")
			}
			return
		}
		if ValidateManifest(v) != nil || !bytes.Equal(manifestFixture(v), data) {
			t.Fatal("noncanonical accepted input")
		}
	})
}
