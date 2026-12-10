package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

type inspectionFault struct{}

func (inspectionFault) Read([]byte) (int, error) { return 0, errors.New("synthetic read fault") }

type inspectionStall struct{}

func (inspectionStall) Read([]byte) (int, error) { return 0, nil }

func TestInspectLabPrivateBundle(t *testing.T) {
	ctx := context.Background()
	// Public fixtures deliberately NOT a valid encrypted archive. The test
	// establishes that signature-only inspection is strictly weaker than AEAD.
	wire := []byte("public synthetic ciphertext commitment fixture")
	envelope := bytes.Repeat([]byte{7}, 64)
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	fp := sha256.Sum256(pk)
	d := sha256.Sum256(wire)
	sign := func(env []byte, digest [32]byte) []byte {
		t.Helper()
		s, e := sk.SignDeterministic(privateStatement(env, digest), &mldsa.Options{Context: labContext})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	sig := sign(envelope, d)
	v, e := InspectLabPrivateBundle(ctx, bytes.NewReader(wire), envelope, pk, sig, d, &fp, int64(len(wire)))
	if e != nil || v.CiphertextSHA256 != d || v.CiphertextBytes != int64(len(wire)) || v.SignerFingerprint != fp {
		t.Fatal(v, e)
	}
	if v, e := VerifyLabPrivateBundle(ctx, bytes.NewReader(wire), make([]byte, 32), bytes.Repeat([]byte{1}, 32), envelope, pk, sig, d, &fp, nexus.RestoreBudget{}); e == nil || v != (BundleEvidence{}) {
		t.Fatal("signature-only fixture accepted as complete bundle")
	}
	wrongFP := sha256.Sum256([]byte("unknown"))
	bad := bytes.Clone(envelope)
	bad[0] ^= 1
	changed := bytes.Clone(wire)
	changed[0] ^= 1
	for _, tc := range []struct {
		name           string
		wire, env, sig []byte
		trust          *[32]byte
		cap            int64
		noRead         bool
	}{
		{"changed bytes", changed, envelope, sig, &fp, 100, false},
		{"truncation", wire[:len(wire)-1], envelope, sig, &fp, 100, false},
		{"trailing", append(bytes.Clone(wire), 0), envelope, sig, &fp, 100, false},
		{"short budget", wire, envelope, sig, &fp, int64(len(wire) - 1), false},
		{"zero budget", wire, envelope, sig, &fp, 0, true},
		{"excessive budget", wire, envelope, sig, &fp, MaxLabInspectionBytes + 1, true},
		{"changed envelope", wire, bad, sig, &fp, 100, true},
		{"untrusted", wire, envelope, sig, &wrongFP, 100, true},
		{"missing trust", wire, envelope, sig, nil, 100, true},
		{"short signature", wire, envelope, sig[:1], &fp, 100, true},
		{"short envelope", wire, envelope[:1], sig, &fp, 100, true},
		{"oversized envelope", wire, make([]byte, maxPrivateMetadata+privateOverhead+1), sig, &fp, 100, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &countedReader{Reader: bytes.NewReader(tc.wire)}
			v, e := InspectLabPrivateBundle(ctx, r, tc.env, pk, tc.sig, d, tc.trust, tc.cap)
			if e == nil || v != (InspectionEvidence{}) {
				t.Fatal(v, e)
			}
			if tc.noRead && r.reads != 0 {
				t.Fatal("read before trusted signature and budget")
			}
		})
	}
	for _, tc := range []struct {
		name string
		r    io.Reader
	}{{"fault", inspectionFault{}}, {"stall", inspectionStall{}}, {"nil source", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			if v, e := InspectLabPrivateBundle(ctx, tc.r, envelope, pk, sig, d, &fp, 100); e == nil || v != (InspectionEvidence{}) {
				t.Fatal(v, e)
			}
		})
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	r := &countedReader{Reader: bytes.NewReader(wire)}
	if v, e := InspectLabPrivateBundle(c, r, envelope, pk, sig, d, &fp, 100); e == nil || v != (InspectionEvidence{}) || r.reads != 0 {
		t.Fatal("cancelled")
	}
	empty := sha256.Sum256(nil)
	if v, e := InspectLabPrivateBundle(ctx, bytes.NewReader(nil), envelope, pk, sign(envelope, empty), empty, &fp, 100); e == nil || v != (InspectionEvidence{}) {
		t.Fatal("empty")
	}
}

// Synthetic repeatable byte stream; no file access or archive creation.
type inspectionZeros struct{}

func (inspectionZeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
func TestInspectionScale(t *testing.T) {
	const size int64 = 64 << 20
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(inspectionZeros{}, size)); e != nil || n != size {
		t.Fatal(n, e)
	}
	var d [32]byte
	copy(d[:], h.Sum(nil))
	sk, e := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	pk := sk.PublicKey().Bytes()
	fp := sha256.Sum256(pk)
	env := bytes.Repeat([]byte{7}, 64)
	sig, e := sk.SignDeterministic(privateStatement(env, d), &mldsa.Options{Context: labContext})
	if e != nil {
		t.Fatal(e)
	}
	v, e := InspectLabPrivateBundle(context.Background(), io.LimitReader(inspectionZeros{}, size), env, pk, sig, d, &fp, size)
	if e != nil || v.CiphertextBytes != size || v.CiphertextSHA256 != d {
		t.Fatal(v, e)
	}
	if v, e := InspectLabPrivateBundle(context.Background(), io.LimitReader(inspectionZeros{}, size+1), env, pk, sig, d, &fp, size); e == nil || v != (InspectionEvidence{}) {
		t.Fatal("limit exceeded")
	}
}
