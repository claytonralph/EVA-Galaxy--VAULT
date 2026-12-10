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
)

func TestVerifyLabBundle(t *testing.T) {
	ctx := context.Background()
	// Public, fixed laboratory credentials and fixed synthetic messages only.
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
	frame := func(kind byte, index uint32, p []byte) []byte {
		aad := binary.BigEndian.AppendUint32(append([]byte{kind}, hdr[:]...), index)
		c := aead.Seal(nil, nil, p, aad)
		return append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(c))), c...)
	}
	p := []byte("public synthetic message")
	h := sha256.Sum256(p)
	end := append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint32(nil, 1), uint64(len(p))), h[:]...)
	fixture := func() []byte { return append(append(bytes.Clone(header), frame(1, 0, p)...), frame(2, 1, end)...) }
	wire, other := fixture(), fixture()
	md := []byte{'N', 'M', 'X', '1', 0, 0, 0, 1, 0, 0, 1, 'a'}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	fp := sha256.Sum256(pk)
	sign := func(m []byte, d [32]byte) []byte {
		t.Helper()
		s, e := sk.SignDeterministic(labManifestStatement(m, d), &mldsa.Options{Context: labContext})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	digest := sha256.Sum256(wire)
	sig := sign(md, digest)
	v, e := VerifyLabBundle(ctx, bytes.NewReader(wire), key, md, pk, sig, &fp)
	if e != nil || v.Entries != 1 || v.Transcript.CiphertextSHA256 != digest || v.Transcript.Records != 1 || v.Transcript.PlaintextBytes != uint64(len(p)) {
		t.Fatal(v, e)
	}
	changed := bytes.Clone(wire)
	changed[len(changed)-1] ^= 1
	md2 := bytes.Clone(md)
	md2[len(md2)-1] = 'b'
	wrongFP := sha256.Sum256([]byte("unknown"))
	malformed := append(bytes.Clone(md), 0)
	for _, tc := range []struct {
		name               string
		wire, md, key, sig []byte
		trust              *[32]byte
	}{
		{"different valid transcript", other, md, key, sig, &fp},
		{"corrupt", changed, md, key, sig, &fp},
		{"truncated", wire[:len(wire)-1], md, key, sig, &fp},
		{"trailing", append(bytes.Clone(wire), 0), md, key, sig, &fp},
		{"metadata substitution", wire, md2, key, sig, &fp},
		{"wrong key", wire, md, bytes.Repeat([]byte{1}, 32), sig, &fp},
		{"unknown signer", wire, md, key, sig, &wrongFP},
		{"missing trust", wire, md, key, sig, nil},
		{"signed malformed metadata", wire, malformed, key, sign(malformed, digest), &fp},
		{"empty metadata", wire, nil, key, sig, &fp},
		{"short signature", wire, md, key, sig[:1], &fp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, e := VerifyLabBundle(ctx, bytes.NewReader(tc.wire), tc.key, tc.md, pk, tc.sig, tc.trust)
			if e == nil || v != (BundleEvidence{}) {
				t.Fatal("partial or invalid acceptance", v, e)
			}
		})
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if v, e := VerifyLabBundle(c, bytes.NewReader(wire), key, md, pk, sig, &fp); e == nil || v != (BundleEvidence{}) {
		t.Fatal("cancelled")
	}
}
