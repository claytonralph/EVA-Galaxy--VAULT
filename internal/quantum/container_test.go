package quantum

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"reflect"
	"testing"
)

func TestLabContainerPrefix(t *testing.T) {
	ctx := context.Background()
	header, err := EncodeLabHeader(syntheticHeader())
	if err != nil {
		t.Fatal(err)
	}
	capsule := []byte("synthetic ciphertext")
	p := LabContainerPrefix{Header: header, Envelopes: [][]byte{bytes.Repeat([]byte{1}, LabEnvelopeBytes), bytes.Repeat([]byte{2}, LabEnvelopeBytes)}, CapsuleBytes: int64(len(capsule)), CapsuleDigest: sha256.Sum256(capsule), PublicKey: make([]byte, LabSignerBytes), Signature: make([]byte, LabSignatureBytes)}
	n := int64(labPrefixSize(len(header), 2)) + p.CapsuleBytes
	prefix, err := EncodeLabContainerPrefix(p, p.CapsuleBytes, n)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("round-trip-and-payload-boundary", func(t *testing.T) {
		r := bytes.NewReader(append(bytes.Clone(prefix), capsule...))
		got, err := ReadLabContainerPrefix(ctx, r, p.CapsuleBytes, n)
		if err != nil || !reflect.DeepEqual(got, p) {
			t.Fatal(err)
		}
		tail, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(tail, capsule) {
			t.Fatal(err)
		}
	})
	t.Run("all-prefix-truncations", func(t *testing.T) {
		for i := range prefix {
			got, err := ReadLabContainerPrefix(ctx, bytes.NewReader(prefix[:i]), p.CapsuleBytes, n)
			if err != errHeader || !reflect.DeepEqual(got, LabContainerPrefix{}) {
				t.Fatal(i, err)
			}
		}
	})
	for _, tc := range []struct {
		name       string
		edit       func([]byte)
		cap, total int64
		early      bool
	}{
		{"wrong-marker", func(b []byte) { b[0] ^= 1 }, p.CapsuleBytes, n, true},
		{"oversize-header", func(b []byte) { binary.BigEndian.PutUint16(b[4:6], 65535) }, p.CapsuleBytes, n, true},
		{"zero-payload", func(b []byte) { clear(b[6:14]) }, p.CapsuleBytes, n, true},
		{"overflow-payload", func(b []byte) { binary.BigEndian.PutUint64(b[6:14], ^uint64(0)) }, p.CapsuleBytes, n, true},
		{"capsule-budget", func([]byte) {}, p.CapsuleBytes - 1, n, true},
		{"total-budget", func([]byte) {}, p.CapsuleBytes, n - 1, true},
		{"header-count-mismatch", func(b []byte) { b[labContainerFixed+headerFixed-1] = 1 }, p.CapsuleBytes, n, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := bytes.Clone(prefix)
			tc.edit(b)
			r := bytes.NewReader(b)
			got, err := ReadLabContainerPrefix(ctx, r, tc.cap, tc.total)
			if err != errHeader || !reflect.DeepEqual(got, LabContainerPrefix{}) {
				t.Fatal(err)
			}
			if tc.early && r.Len() != len(b)-labContainerFixed {
				t.Fatal("premature metadata read")
			}
		})
	}
	t.Run("encoder-total-budget", func(t *testing.T) {
		if out, err := EncodeLabContainerPrefix(p, p.CapsuleBytes, n-1); out != nil || err != errHeader {
			t.Fatal(err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		cancel()
		r := bytes.NewReader(prefix)
		if got, err := ReadLabContainerPrefix(c, r, p.CapsuleBytes, n); err != errHeader || !reflect.DeepEqual(got, LabContainerPrefix{}) || r.Len() != len(prefix) {
			t.Fatal(err)
		}
	})
}
