package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"testing"
)

func TestVerifyLabManifest(t *testing.T) {
	ctx := context.Background()
	// Public fixed key for laboratory tests only.
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	fp := sha256.Sum256(pk)
	metadata := []byte{'N', 'M', 'X', '1', 0, 0, 0, 1, 0, 0, 1, 'a'}
	transcript := sha256.Sum256([]byte("synthetic transcript commitment"))
	sign := func(msg []byte) []byte {
		t.Helper()
		s, e := sk.SignDeterministic(msg, &mldsa.Options{Context: labContext})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	sig := sign(labManifestStatement(metadata, transcript))
	v, e := VerifyLabManifest(ctx, metadata, transcript, pk, sig, &fp)
	if e != nil || len(v) != 1 || v[0].Path != "a" {
		t.Fatal("manifest", e)
	}
	altered := bytes.Clone(metadata)
	altered[len(altered)-1] = 'b'
	wrongDigest := sha256.Sum256([]byte("other"))
	wrongTrust := sha256.Sum256([]byte("unknown"))
	malformed := append(bytes.Clone(metadata), 0)
	for _, tc := range []struct {
		name  string
		m, s  []byte
		d     [32]byte
		trust *[32]byte
	}{
		{"metadata substitution", altered, sig, transcript, &fp},
		{"digest substitution", metadata, sig, wrongDigest, &fp},
		{"untrusted key", metadata, sig, transcript, &wrongTrust},
		{"no trust", metadata, sig, transcript, nil},
		{"other statement", metadata, sign(metadata), transcript, &fp},
		{"signed malformed metadata", malformed, sign(labManifestStatement(malformed, transcript)), transcript, &fp},
		{"empty", nil, sig, transcript, &fp},
		{"oversized", make([]byte, MaxLabManifestBytes+1), sig, transcript, &fp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if v, e := VerifyLabManifest(ctx, tc.m, tc.d, pk, tc.s, tc.trust); v != nil || e == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if v, e := VerifyLabManifest(c, metadata, transcript, pk, sig, &fp); v != nil || e == nil {
		t.Fatal("cancelled")
	}
}
