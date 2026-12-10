//go:build go1.27

package quantum

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"testing"
)

func labKeyPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pk := key.PublicKey().Bytes()
	if len(pk) != LabPublicKeyBytes || len(sk) != LabPrivateKeyBytes {
		t.Fatal("unexpected key encoding sizes")
	}
	return pk, sk
}

func TestLabEnvelope(t *testing.T) {
	pk, sk := labKeyPair(t)
	_, other := labKeyPair(t)
	fixture := bytes.Repeat([]byte{0x42}, LabFileKeyBytes)
	c := LabContext{sha256.Sum256([]byte("synthetic header")), 0}
	sealed, err := SealLabKey(pk, fixture, c)
	if err != nil || len(sealed) != LabEnvelopeBytes {
		t.Fatal("seal", err)
	}
	t.Run("round-trip", func(t *testing.T) {
		got, err := OpenLabKey(sk, sealed, c)
		if err != nil || !bytes.Equal(got, fixture) {
			t.Fatal("open", err)
		}
	})
	t.Run("fresh-sealing", func(t *testing.T) {
		second, err := SealLabKey(pk, fixture, c)
		if err != nil || bytes.Equal(second, sealed) {
			t.Fatal("fresh seal", err)
		}
		got, err := OpenLabKey(sk, second, c)
		if err != nil || !bytes.Equal(got, fixture) {
			t.Fatal("second open", err)
		}
	})
	t.Run("suite-correspondence", func(t *testing.T) {
		key, err := hpke.MLKEM768X25519().NewPrivateKey(sk)
		if err != nil {
			t.Fatal(err)
		}
		got, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), labInfo(c), sealed)
		if err != nil || !bytes.Equal(got, fixture) {
			t.Fatal("standard library correspondence", err)
		}
	})
	changedHeader := c
	changedHeader.HeaderDigest[0] ^= 1
	changedSlot := c
	changedSlot.Slot++
	invalidSlot := c
	invalidSlot.Slot = labSlotLimit
	changedEnvelope := bytes.Clone(sealed)
	changedEnvelope[len(changedEnvelope)-1] ^= 1
	for _, tc := range []struct {
		name string
		key  []byte
		data []byte
		ctx  LabContext
	}{
		{"wrong-recipient", other, sealed, c},
		{"changed-header", sk, sealed, changedHeader},
		{"changed-slot", sk, sealed, changedSlot},
		{"invalid-slot", sk, sealed, invalidSlot},
		{"short-envelope", sk, sealed[:len(sealed)-1], c},
		{"long-envelope", sk, append(bytes.Clone(sealed), 0), c},
		{"changed-envelope", sk, changedEnvelope, c},
		{"short-private-key", sk[:len(sk)-1], sealed, c},
		{"missing-private-key", nil, sealed, c},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := OpenLabKey(tc.key, tc.data, tc.ctx)
			if got != nil || err != errEnvelope {
				t.Fatal("invalid envelope accepted or wrong error")
			}
		})
	}
	for _, tc := range []struct {
		name string
		pub  []byte
		key  []byte
		ctx  LabContext
	}{
		{"short-public-key", pk[:len(pk)-1], fixture, c},
		{"missing-public-key", nil, fixture, c},
		{"short-file-key", pk, fixture[:len(fixture)-1], c},
		{"invalid-seal-slot", pk, fixture, invalidSlot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SealLabKey(tc.pub, tc.key, tc.ctx)
			if got != nil || err != errEnvelope {
				t.Fatal("invalid seal input accepted or wrong error")
			}
		})
	}
}
