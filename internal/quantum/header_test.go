package quantum

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"testing"
)

func syntheticHeader() LabHeader {
	d := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	return LabHeader{d("archive"), d("salt"), d("sender"), [][32]byte{d("first"), d("second")}}
}

func TestLabHeader(t *testing.T) {
	h := syntheticHeader()
	wire, err := EncodeLabHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("canonical-round-trip", func(t *testing.T) {
		got, err := DecodeLabHeader(wire)
		if err != nil || !reflect.DeepEqual(got, h) {
			t.Fatal(got, err)
		}
		d, err := LabHeaderDigest(got)
		if err != nil || d != sha256.Sum256(wire) {
			t.Fatal(d, err)
		}
		encoded, err := EncodeLabHeader(got)
		if err != nil || !bytes.Equal(encoded, wire) {
			t.Fatal(err)
		}
	})
	t.Run("detached-decoding", func(t *testing.T) {
		input := bytes.Clone(wire)
		got, err := DecodeLabHeader(input)
		clear(input)
		if err != nil || !reflect.DeepEqual(got, h) {
			t.Fatal(got, err)
		}
	})
	t.Run("all-strict-prefixes", func(t *testing.T) {
		for i := range wire {
			got, err := DecodeLabHeader(wire[:i])
			if err != errHeader || !reflect.DeepEqual(got, LabHeader{}) {
				t.Fatal(i, err)
			}
		}
	})
	for _, tc := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{"domain", func(b []byte) []byte { b[0] ^= 1; return b }},
		{"count-zero", func(b []byte) []byte { b[headerFixed-1] = 0; return b }},
		{"count-excess", func(b []byte) []byte { b[headerFixed-1] = 17; return b }},
		{"count-mismatch", func(b []byte) []byte { b[headerFixed-1] = 1; return b }},
		{"trailing", func(b []byte) []byte { return append(b, 0) }},
		{"duplicate", func(b []byte) []byte { copy(b[headerFixed+32:], b[headerFixed:headerFixed+32]); return b }},
		{"zero-recipient", func(b []byte) []byte { clear(b[headerFixed : headerFixed+32]); return b }},
		{"zero-salt", func(b []byte) []byte { clear(b[len(headerDomain)+32 : len(headerDomain)+64]); return b }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeLabHeader(tc.edit(bytes.Clone(wire)))
			if err != errHeader || !reflect.DeepEqual(got, LabHeader{}) {
				t.Fatal(got, err)
			}
		})
	}
	t.Run("maximum-recipients", func(t *testing.T) {
		max := h
		max.Recipients = nil
		for i := 0; i < labSlotLimit; i++ {
			max.Recipients = append(max.Recipients, sha256.Sum256([]byte{byte(i)}))
		}
		out, err := EncodeLabHeader(max)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeLabHeader(out)
		if err != nil || !reflect.DeepEqual(got, max) {
			t.Fatal(err)
		}
		max.Recipients = append(max.Recipients, sha256.Sum256([]byte("extra")))
		if out, err := EncodeLabHeader(max); out != nil || err != errHeader {
			t.Fatal(err)
		}
	})
}

func TestLabEnvelopeStatement(t *testing.T) {
	h := syntheticHeader()
	envelopes := [][]byte{bytes.Repeat([]byte{1}, LabEnvelopeBytes), bytes.Repeat([]byte{2}, LabEnvelopeBytes)}
	digest := sha256.Sum256([]byte("synthetic ciphertext"))
	original, err := LabEnvelopeStatement(h, envelopes, digest)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		header LabHeader
		slots  [][]byte
		digest [32]byte
		ok     bool
	}{
		{"same", h, envelopes, digest, true},
		{"reordered", h, [][]byte{envelopes[1], envelopes[0]}, digest, true},
		{"different-capsule", h, envelopes, sha256.Sum256([]byte("other")), true},
		{"missing", h, envelopes[:1], digest, false},
		{"short", h, [][]byte{envelopes[0][:LabEnvelopeBytes-1], envelopes[1]}, digest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LabEnvelopeStatement(tc.header, tc.slots, tc.digest)
			if (err == nil) != tc.ok || (!tc.ok && got != nil) {
				t.Fatal(err)
			}
			if tc.ok && bytes.Equal(got, original) != (tc.name == "same") {
				t.Fatal("statement equality")
			}
		})
	}
}
