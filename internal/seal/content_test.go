package seal

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

func TestMappedBundle(t *testing.T) {
	ctx := context.Background()
	// Fixed public laboratory credentials and synthetic content only.
	key := make([]byte, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte("VAULT-AEGIS-LAB-01")
	hdr := sha256.Sum256(header)
	frame := func(kind byte, i uint32, p []byte) []byte {
		aad := binary.BigEndian.AppendUint32(append([]byte{kind}, hdr[:]...), i)
		c := aead.Seal(nil, nil, p, aad)
		return append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(c))), c...)
	}
	wire := func(a, b string) []byte {
		h := sha256.Sum256([]byte(a + b))
		end := append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint32(nil, 2), uint64(len(a+b))), h[:]...)
		return append(append(append(bytes.Clone(header), frame(1, 0, []byte(a))...), frame(1, 1, []byte(b))...), frame(2, 2, end)...)
	}
	metadata := func(a, b string) []byte {
		m := binary.BigEndian.AppendUint32([]byte("NMX2"), 2)
		for i, s := range []string{a, b} {
			h := sha256.Sum256([]byte(s))
			m = binary.BigEndian.AppendUint16(append(m, 0), 1)
			m = binary.BigEndian.AppendUint64(m, uint64(len(s)))
			m = append(m, h[:]...)
			m = append(m, byte('a'+i))
		}
		return m
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	fp := sha256.Sum256(pk)
	sign := func(m, w []byte) []byte {
		t.Helper()
		s, e := sk.SignDeterministic(labManifestStatement(m, sha256.Sum256(w)), &mldsa.Options{Context: labContext})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	w := wire("abcd", "efg")
	m := metadata("abc", "defg")
	sig := sign(m, w)
	budget := nexus.RestoreBudget{Entries: 2, TotalBytes: 7, FileBytes: 4}
	for _, tc := range []struct {
		name    string
		w, m, s []byte
		budget  nexus.RestoreBudget
		ok      bool
	}{
		{"cross record boundary", w, m, sig, budget, true},
		{"signed wrong file digest", w, metadata("abX", "defg"), sign(metadata("abX", "defg"), w), budget, false},
		{"signed too short", w, metadata("abc", "def"), sign(metadata("abc", "def"), w), budget, false},
		{"signed too long", w, metadata("abcd", "efgh"), sign(metadata("abcd", "efgh"), w), nexus.RestoreBudget{Entries: 2, TotalBytes: 8, FileBytes: 4}, false},
		{"alternate valid transcript", wire("abcd", "efg"), m, sig, budget, false},
		{"metadata substitution", w, metadata("abcd", "efg"), sig, budget, false},
		{"truncated", w[:len(w)-1], m, sig, budget, false},
		{"insufficient budget", w, m, sig, nexus.RestoreBudget{Entries: 2, TotalBytes: 6, FileBytes: 4}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, e := VerifyLabContentBundle(ctx, bytes.NewReader(tc.w), key, tc.m, pk, tc.s, &fp, tc.budget)
			if (e == nil) != tc.ok {
				t.Fatal(v, e)
			}
			if tc.ok {
				if v.Entries != 2 || v.Transcript.PlaintextBytes != 7 {
					t.Fatal(v)
				}
			} else if v != (BundleEvidence{}) {
				t.Fatal("partial evidence")
			}
		})
	}
}
