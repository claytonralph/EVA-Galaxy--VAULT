//go:build go1.27

package hpkecheck

import (
	"bytes"
	"crypto/hpke"
	"testing"
)

// TestLabQuantumSuite exercises the standard library only, with synthetic
// keys and data. It does not define an archive wire format or a slot scheme.
func TestLabQuantumSuite(t *testing.T) {
	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
	key, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kem.NewPublicKey(key.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	key, err = kem.NewPrivateKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("EVA-GALAXY VAULT laboratory suite qualification")
	fixture := bytes.Repeat([]byte{0x42}, 32)
	sealed, err := hpke.Seal(pub, kdf, aead, info, fixture)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("round-trip", func(t *testing.T) {
		got, err := hpke.Open(key, kdf, aead, info, sealed)
		if err != nil || !bytes.Equal(got, fixture) {
			t.Fatal("suite round trip failed", err)
		}
	})
	t.Run("fresh-sealing", func(t *testing.T) {
		second, err := hpke.Seal(pub, kdf, aead, info, fixture)
		if err != nil || bytes.Equal(second, sealed) {
			t.Fatal("fresh sealing failed", err)
		}
		got, err := hpke.Open(key, kdf, aead, info, second)
		if err != nil || !bytes.Equal(got, fixture) {
			t.Fatal("second round trip failed", err)
		}
	})
	t.Run("different-recipient", func(t *testing.T) {
		other, err := kem.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hpke.Open(other, kdf, aead, info, sealed); err == nil {
			t.Fatal("incorrect recipient accepted")
		}
	})
	t.Run("different-context", func(t *testing.T) {
		if _, err := hpke.Open(key, kdf, aead, []byte("different laboratory context"), sealed); err == nil {
			t.Fatal("incorrect context accepted")
		}
	})
}
