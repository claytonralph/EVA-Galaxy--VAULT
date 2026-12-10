package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// Only used to package public laboratory fixtures, never arbitrary user files.
func capsuleFixture(envelope, pk, sig []byte, commitment [32]byte, wire []byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte("VLC1"), uint32(len(envelope)))
	for _, p := range [][]byte{commitment[:], pk, sig, envelope, wire} {
		b = append(b, p...)
	}
	return b
}

type capsuleShortReader struct{ r io.Reader }

func (r capsuleShortReader) Read(p []byte) (int, error) { return r.r.Read(p[:min(3, len(p))]) }

func TestCapsuleInspection(t *testing.T) {
	ctx := context.Background()
	wire := []byte("public signed but deliberately nonarchive fixture")
	envelope := bytes.Repeat([]byte{7}, 64)
	d := sha256.Sum256(wire)
	sk, e := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	pk := sk.PublicKey().Bytes()
	fp := sha256.Sum256(pk)
	sig, e := sk.SignDeterministic(privateStatement(envelope, d), &mldsa.Options{Context: labContext})
	if e != nil {
		t.Fatal(e)
	}
	capsule := capsuleFixture(envelope, pk, sig, d, wire)
	for _, tc := range []struct {
		name   string
		source io.Reader
	}{{"ordinary", bytes.NewReader(capsule)}, {"short reads", capsuleShortReader{bytes.NewReader(capsule)}}} {
		t.Run(tc.name, func(t *testing.T) {
			v, e := InspectLabCapsule(ctx, tc.source, &fp, int64(len(wire)))
			if e != nil || v.CiphertextSHA256 != d || v.CiphertextBytes != int64(len(wire)) {
				t.Fatal(v, e)
			}
		})
	}
	// All strict prefixes of a complete capsule, including every header byte.
	for i := range capsule {
		if v, e := InspectLabCapsule(ctx, bytes.NewReader(capsule[:i]), &fp, 100); e == nil || v != (InspectionEvidence{}) {
			t.Fatalf("accepted prefix %d", i)
		}
	}
	t.Logf("%d truncated capsule prefixes rejected", len(capsule))
	mutate := func(i int) []byte { b := bytes.Clone(capsule); b[i] ^= 1; return b }
	length := func(n uint32) []byte { b := bytes.Clone(capsule); binary.BigEndian.PutUint32(b[4:8], n); return b }
	wrong := sha256.Sum256([]byte("untrusted"))
	for _, tc := range []struct {
		name  string
		data  []byte
		trust *[32]byte
		cap   int64
	}{
		{"marker", mutate(0), &fp, 100}, {"short envelope", length(35), &fp, 100}, {"oversized envelope", length(^uint32(0)), &fp, 100},
		{"commitment", mutate(8), &fp, 100}, {"signer", mutate(40), &fp, 100}, {"signature", mutate(40 + 1952), &fp, 100},
		{"metadata", mutate(capsulePrefixBytes), &fp, 100}, {"payload", mutate(len(capsule) - 1), &fp, 100},
		{"trailing", append(bytes.Clone(capsule), 0), &fp, 100}, {"untrusted", capsule, &wrong, 100}, {"no trust", capsule, nil, 100},
		{"short budget", capsule, &fp, int64(len(wire) - 1)}, {"invalid budget", capsule, &fp, 0}, {"large budget", capsule, &fp, MaxLabInspectionBytes + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, e := InspectLabCapsule(ctx, bytes.NewReader(tc.data), tc.trust, tc.cap)
			if e == nil || v != (InspectionEvidence{}) {
				t.Fatal(v, e)
			}
		})
	}
	for _, r := range []io.Reader{nil, inspectionStall{}, inspectionFault{}} {
		if v, e := InspectLabCapsule(ctx, r, &fp, 100); e == nil || v != (InspectionEvidence{}) {
			t.Fatal(v, e)
		}
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	r := &countedReader{Reader: bytes.NewReader(capsule)}
	if v, e := InspectLabCapsule(c, r, &fp, 100); e == nil || v != (InspectionEvidence{}) || r.reads != 0 {
		t.Fatal(v, e)
	}
	if v, e := VerifyLabCapsule(ctx, bytes.NewReader(capsule), make([]byte, 32), bytes.Repeat([]byte{1}, 32), &fp, nexus.RestoreBudget{}); e == nil || v != (BundleEvidence{}) {
		t.Fatal("signature-only fixture accepted as valid bundle")
	}
}
