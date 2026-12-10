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

type countedReader struct {
	*bytes.Reader
	reads int
}

func (r *countedReader) Read(p []byte) (int, error) {
	r.reads++
	return r.Reader.Read(p)
}

func TestPrivateBundle(t *testing.T) {
	ctx := context.Background()
	// Public laboratory keys and fixed messages, not user data.
	dataKey := bytes.Repeat([]byte{1}, 32)
	metaKey := bytes.Repeat([]byte{2}, 32)
	newAEAD := func(key []byte) cipher.AEAD {
		t.Helper()
		b, e := aes.NewCipher(key)
		if e != nil {
			t.Fatal(e)
		}
		a, e := cipher.NewGCMWithRandomNonce(b)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	a := newAEAD(dataKey)
	header := []byte("VAULT-AEGIS-LAB-01")
	hdr := sha256.Sum256(header)
	frame := func(kind byte, i uint32, p []byte) []byte {
		aad := binary.BigEndian.AppendUint32(append([]byte{kind}, hdr[:]...), i)
		c := a.Seal(nil, nil, p, aad)
		return append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(c))), c...)
	}
	p := []byte("public synthetic content")
	h := sha256.Sum256(p)
	end := append(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint32(nil, 1), uint64(len(p))), h[:]...)
	wire := func() []byte { return append(append(bytes.Clone(header), frame(1, 0, p)...), frame(2, 1, end)...) }
	w := wire()
	digest := sha256.Sum256(w)
	name := []byte("synthetic-filename.txt")
	md := binary.BigEndian.AppendUint32([]byte("NMX2"), 1)
	md = binary.BigEndian.AppendUint16(append(md, 0), uint16(len(name)))
	md = binary.BigEndian.AppendUint64(md, uint64(len(p)))
	md = append(append(md, h[:]...), name...)
	meta := newAEAD(metaKey)
	enc := func(m []byte, d [32]byte) []byte { return meta.Seal(nil, nil, m, privateContext(d)) }
	envelope := enc(md, digest)
	if bytes.Equal(envelope, enc(md, digest)) || bytes.Contains(envelope, name) || bytes.Contains(envelope, h[:]) {
		t.Fatal("unexpected public fixture representation")
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	fp := sha256.Sum256(pk)
	sign := func(e []byte, d [32]byte) []byte {
		t.Helper()
		s, err := sk.SignDeterministic(privateStatement(e, d), &mldsa.Options{Context: labContext})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sig := sign(envelope, digest)
	// Credential-free inspection and full keyed verification are different gates.
	if v, e := InspectLabPrivateBundle(ctx, bytes.NewReader(w), envelope, pk, sig, digest, &fp, int64(len(w))); e != nil || v.CiphertextSHA256 != digest {
		t.Fatal("inspection of actual laboratory ciphertext", v, e)
	}
	budget := nexus.RestoreBudget{Entries: 1, TotalBytes: uint64(len(p)), FileBytes: uint64(len(p))}
	capsule := capsuleFixture(envelope, pk, sig, digest, w)
	t.Run("single stream capsule", func(t *testing.T) {
		if v, e := InspectLabCapsule(ctx, bytes.NewReader(capsule), &fp, int64(len(w))); e != nil || v.CiphertextSHA256 != digest {
			t.Fatal(v, e)
		}
		if v, e := VerifyLabCapsule(ctx, capsuleShortReader{bytes.NewReader(capsule)}, dataKey, metaKey, &fp, budget); e != nil || v.Entries != 1 || v.Transcript.CiphertextSHA256 != digest {
			t.Fatal(v, e)
		}
		if v, e := VerifyLabCapsule(ctx, bytes.NewReader(append(bytes.Clone(capsule), 0)), dataKey, metaKey, &fp, budget); e == nil || v != (BundleEvidence{}) {
			t.Fatal("trailing capsule accepted")
		}
		if v, e := VerifyLabCapsule(ctx, bytes.NewReader(capsule), dataKey, bytes.Repeat([]byte{4}, 32), &fp, budget); e == nil || v != (BundleEvidence{}) {
			t.Fatal("wrong key accepted")
		}
	})
	bad := bytes.Clone(envelope)
	bad[len(bad)-1] ^= 1
	malformed := enc(append(bytes.Clone(md), 0), digest)
	badContent := bytes.Clone(md)
	badContent[19] ^= 1
	wrongContent := enc(badContent, digest)
	other := sha256.Sum256([]byte("different commitment"))
	wrongTrust := sha256.Sum256([]byte("unknown signer"))
	for _, tc := range []struct {
		name              string
		w, dk, mk, e, sig []byte
		d                 [32]byte
		trust             *[32]byte
		ok, noRead        bool
	}{
		{"valid", w, dataKey, metaKey, envelope, sig, digest, &fp, true, false},
		{"equal keys", w, dataKey, dataKey, envelope, sig, digest, &fp, false, true},
		{"wrong metadata key", w, dataKey, bytes.Repeat([]byte{3}, 32), envelope, sig, digest, &fp, false, true},
		{"wrong data key", w, bytes.Repeat([]byte{3}, 32), metaKey, envelope, sig, digest, &fp, false, false},
		{"unsigned substitution", w, dataKey, metaKey, bad, sig, digest, &fp, false, true},
		{"signed invalid tag", w, dataKey, metaKey, bad, sign(bad, digest), digest, &fp, false, true},
		{"signed wrong context", w, dataKey, metaKey, envelope, sign(envelope, other), other, &fp, false, true},
		{"unknown signer", w, dataKey, metaKey, envelope, sig, digest, &wrongTrust, false, true},
		{"missing trust", w, dataKey, metaKey, envelope, sig, digest, nil, false, true},
		{"short signature", w, dataKey, metaKey, envelope, sig[:1], digest, &fp, false, true},
		{"malformed metadata", w, dataKey, metaKey, malformed, sign(malformed, digest), digest, &fp, false, true},
		{"wrong content digest", w, dataKey, metaKey, wrongContent, sign(wrongContent, digest), digest, &fp, false, false},
		{"alternate valid transcript", wire(), dataKey, metaKey, envelope, sig, digest, &fp, false, false},
		{"truncated transcript", w[:len(w)-1], dataKey, metaKey, envelope, sig, digest, &fp, false, false},
		{"short envelope", w, dataKey, metaKey, envelope[:10], sig, digest, &fp, false, true},
		{"oversized envelope", w, dataKey, metaKey, make([]byte, maxPrivateMetadata+privateOverhead+1), sig, digest, &fp, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &countedReader{Reader: bytes.NewReader(tc.w)}
			v, e := VerifyLabPrivateBundle(ctx, r, tc.dk, tc.mk, tc.e, pk, tc.sig, tc.d, tc.trust, budget)
			if (e == nil) != tc.ok || (!tc.ok && v != (BundleEvidence{})) {
				t.Fatal(v, e)
			}
			if tc.ok && (v.Entries != 1 || v.Transcript.CiphertextSHA256 != digest || v.Transcript.PlaintextBytes != uint64(len(p))) {
				t.Fatal(v)
			}
			if tc.noRead && r.reads != 0 {
				t.Fatal("premature payload read")
			}
		})
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	r := &countedReader{Reader: bytes.NewReader(w)}
	if v, e := VerifyLabPrivateBundle(c, r, dataKey, metaKey, envelope, pk, sig, digest, &fp, budget); e == nil || v != (BundleEvidence{}) || r.reads != 0 {
		t.Fatal("cancelled")
	}
}
