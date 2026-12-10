package aegis

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func fixtureKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(k) })
	return k
}

func TestRecordRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil}, {"unicode", []byte("Synthetic fixture: Grüß dich 世界")}, {"one-byte", []byte{0xff}},
		{"maximum", bytes.Repeat([]byte{0x71}, maxRecordBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := fixtureKey(t)
			context := []byte("synthetic fixture context v1")
			before := sha256.Sum256(tc.data)
			sealed, err := sealRecord(key, tc.data, context)
			if err != nil {
				t.Fatal(err)
			}
			if len(sealed) != len(tc.data)+recordOverhead {
				t.Fatal("wrong record overhead")
			}
			got, err := openRecord(key, sealed, context)
			if err != nil {
				t.Fatal(err)
			}
			if sha256.Sum256(got) != before || sha256.Sum256(tc.data) != before {
				t.Fatal("restoration or source mismatch")
			}
		})
	}
}

func TestRecordRejection(t *testing.T) {
	key := fixtureKey(t)
	context := []byte("fixture/v1/record/0")
	sealed, err := sealRecord(key, []byte("public synthetic bytes"), context)
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(sealed)
	flip := func(i int) []byte { b := bytes.Clone(sealed); b[i] ^= 1; return b }
	for _, tc := range []struct {
		name                 string
		key, record, context []byte
	}{
		{"wrong-key", fixtureKey(t), sealed, context},
		{"invalid-key-size", key[:16], sealed, context},
		{"wrong-context", key, sealed, []byte("fixture/v1/record/1")},
		{"nonce-mutated", key, flip(0), context},
		{"ciphertext-mutated", key, flip(12), context},
		{"tag-mutated", key, flip(len(sealed) - 1), context},
		{"truncated", key, sealed[:len(sealed)-1], context},
		{"empty", key, nil, context},
		{"appended", key, append(bytes.Clone(sealed), 0), context},
		{"oversized-record", key, make([]byte, maxRecordBytes+recordOverhead+1), context},
		{"oversized-context", key, sealed, make([]byte, maxContextBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := openRecord(tc.key, tc.record, tc.context)
			if err == nil || got != nil {
				t.Fatal("invalid record yielded plaintext")
			}
		})
	}
	if !bytes.Equal(sealed, original) {
		t.Fatal("input record modified")
	}
}

func TestRecordSealBounds(t *testing.T) {
	key := fixtureKey(t)
	for _, tc := range []struct {
		name               string
		key, data, context []byte
	}{
		{"oversized-plaintext", key, make([]byte, maxRecordBytes+1), nil},
		{"oversized-context", key, nil, make([]byte, maxContextBytes+1)},
		{"invalid-key-size", key[:24], nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if b, err := sealRecord(tc.key, tc.data, tc.context); err == nil || b != nil {
				t.Fatal("bad input accepted")
			}
		})
	}
}

func TestRecordRandomNonceSample(t *testing.T) {
	key := fixtureKey(t)
	seen := make(map[string]bool)
	for i := 0; i < 1024; i++ {
		b, err := sealRecord(key, []byte("same synthetic data"), nil)
		if err != nil {
			t.Fatal(err)
		}
		nonce := string(b[:12])
		if seen[nonce] {
			t.Fatal("duplicate sample nonce")
		}
		seen[nonce] = true
	}
	// Sampling is a regression test, not a proof of nonce uniqueness.
}
