package aegis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"
)

func TestLabVerifier(t *testing.T) {
	key := fixtureKey(t)
	parts := [][]byte{[]byte("synthetic alpha"), []byte("synthetic beta")}
	frame := func(kind byte, i uint32, p []byte) []byte {
		t.Helper()
		s, err := sealRecord(key, p, labContext(kind, i))
		if err != nil {
			t.Fatal(err)
		}
		return append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(s))), s...)
	}
	end := func(n uint32, p []byte) []byte {
		h := sha256.Sum256(p)
		return append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint32(nil, n), uint64(len(p))), h[:]...)
	}
	a, b := frame(1, 0, parts[0]), frame(1, 1, parts[1])
	terminal := frame(2, 2, end(2, bytes.Join(parts, nil)))
	join := func(f ...[]byte) []byte { return append(bytes.Clone(labHeader), bytes.Join(f, nil)...) }
	valid := join(a, b, terminal)
	corrupt := bytes.Clone(valid)
	corrupt[len(labHeader)+6] ^= 1
	badHeader := bytes.Clone(valid)
	badHeader[0] ^= 1
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		data []byte
		k    []byte
		ctx  context.Context
		ok   bool
	}{
		{"valid", valid, key, nil, true}, {"empty archive", join(frame(2, 0, end(0, nil))), key, nil, true},
		{"wrong key", valid, fixtureKey(t), nil, false}, {"bad header", badHeader, key, nil, false}, {"corrupt", corrupt, key, nil, false},
		{"missing terminal", join(a, b), key, nil, false}, {"reordered", join(b, a, terminal), key, nil, false},
		{"duplicate", join(a, a, terminal), key, nil, false}, {"trailing", append(bytes.Clone(valid), 0), key, nil, false},
		{"wrong terminal count", join(a, b, frame(2, 2, end(3, bytes.Join(parts, nil)))), key, nil, false},
		{"wrong terminal digest", join(a, b, frame(2, 2, end(2, []byte("incorrect")))), key, nil, false},
		{"oversized length", join(binary.BigEndian.AppendUint32([]byte{1}, maxRecordBytes+recordOverhead+1)), key, nil, false},
		{"unknown kind", join(binary.BigEndian.AppendUint32([]byte{9}, recordOverhead)), key, nil, false},
		{"empty data", join(frame(1, 0, nil)), key, nil, false}, {"cancelled", valid, key, ctx, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.ctx
			if c == nil {
				c = context.Background()
			}
			if (verifyLab(c, bytes.NewReader(tc.data), tc.k) == nil) != tc.ok {
				t.Fatal("unexpected result")
			}
		})
	}
	for n := 0; n < len(valid); n++ {
		if verifyLab(context.Background(), bytes.NewReader(valid[:n]), key) == nil {
			t.Fatalf("accepted truncated prefix %d", n)
		}
	}
	t.Logf("all %d proper byte prefixes rejected", len(valid))
}

func TestLabVerifierBudgets(t *testing.T) {
	key := fixtureKey(t)
	for _, tc := range []struct {
		name  string
		count int
		size  int
	}{{"record count", labMaxRecords, 1}, {"aggregate bytes", labMaxBytes / maxRecordBytes, maxRecordBytes}} {
		t.Run(tc.name, func(t *testing.T) {
			p := bytes.Repeat([]byte{0x61}, tc.size)
			h := sha256.New()
			var data bytes.Buffer
			data.Write(labHeader)
			frame := func(kind byte, i uint32, p []byte) []byte {
				s, e := sealRecord(key, p, labContext(kind, i))
				if e != nil {
					t.Fatal(e)
				}
				return append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(s))), s...)
			}
			for i := 0; i < tc.count; i++ {
				data.Write(frame(1, uint32(i), p))
				h.Write(p)
			}
			terminal := binary.BigEndian.AppendUint32(nil, uint32(tc.count))
			terminal = binary.BigEndian.AppendUint64(terminal, uint64(tc.count*tc.size))
			terminal = append(terminal, h.Sum(nil)...)
			if e := verifyLab(context.Background(), io.MultiReader(bytes.NewReader(data.Bytes()), bytes.NewReader(frame(2, uint32(tc.count), terminal))), key); e != nil {
				t.Fatal(e)
			}
			prefix := binary.BigEndian.AppendUint32([]byte{1}, recordOverhead+1)
			if verifyLab(context.Background(), io.MultiReader(bytes.NewReader(data.Bytes()), bytes.NewReader(prefix)), key) == nil {
				t.Fatal("limit exceeded")
			}
		})
	}
}
