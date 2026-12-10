package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"io"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/quantum"
)

func TestLabQuantumStream(t *testing.T) {
	ctx := context.Background()
	// Public synthetic signing fixture, not a real identity.
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	pin := sha256.Sum256(pk)
	sign := func(statement []byte) []byte {
		t.Helper()
		sig, err := sk.SignDeterministic(statement, &mldsa.Options{Context: labContext})
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	// Ciphertext-only synthetic fixture: no assertion of decryptability.
	wire := []byte("public synthetic ciphertext inspection fixture")
	innerDigest := sha256.Sum256(wire)
	meta := bytes.Repeat([]byte{7}, 64)
	capsule := capsuleFixture(meta, pk, sign(privateStatement(meta, innerDigest)), innerDigest, wire)
	h := quantum.LabHeader{
		ArchiveID: sha256.Sum256([]byte("synthetic archive")),
		Salt: sha256.Sum256([]byte("synthetic salt")),
		Sender: pin,
		Recipients: [][32]byte{sha256.Sum256([]byte("synthetic recipient"))},
	}
	header, err := quantum.EncodeLabHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	slots := [][]byte{bytes.Repeat([]byte{1}, quantum.LabEnvelopeBytes)}
	d := sha256.Sum256(capsule)
	statement, err := quantum.LabEnvelopeStatement(h, slots, d)
	if err != nil {
		t.Fatal(err)
	}
	sig := sign(statement)
	n := int64(len(capsule))
	other := sha256.Sum256([]byte("unknown"))
	for _, tc := range []struct {
		name string
		source []byte
		length, budget int64
		expected [32]byte
		signature []byte
		pin *[32]byte
		ok, noRead bool
	}{
		{"valid", capsule, n, n, d, sig, &pin, true, false},
		{"truncated", capsule[:len(capsule)-1], n, n, d, sig, &pin, false, false},
		{"extra", append(bytes.Clone(capsule), 0), n, n, d, sig, &pin, false, false},
		{"short-declaration", capsule, n-1, n, d, sig, &pin, false, false},
		{"long-declaration", capsule, n+1, n+1, d, sig, &pin, false, false},
		{"over-budget", capsule, n, n-1, d, sig, &pin, false, true},
		{"hard-cap", capsule, n, MaxLabQuantumCapsuleBytes+1, d, sig, &pin, false, true},
		{"zero-length", capsule, 0, n, d, sig, &pin, false, true},
		{"untrusted", capsule, n, n, d, sig, &other, false, true},
		{"unsigned", capsule, n, n, d, nil, &pin, false, true},
		{"unauthenticated-digest", capsule, n, n, other, sig, &pin, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &countedReader{Reader: bytes.NewReader(tc.source)}
			got, err := VerifyLabQuantumStream(ctx, header, slots, r, tc.length, tc.budget, tc.expected, pk, tc.signature, tc.pin)
			if (err == nil) != tc.ok || (!tc.ok && got != (InspectionEvidence{})) {
				t.Fatal(got, err)
			}
			if tc.noRead && r.reads != 0 {
				t.Fatal("premature ciphertext read")
			}
			if tc.ok && (got.CiphertextSHA256 != innerDigest || got.SignerFingerprint != pin) {
				t.Fatal(got)
			}
		})
	}
	t.Run("segmented", func(t *testing.T) {
		r := capsuleShortReader{bytes.NewReader(capsule)}
		got, err := VerifyLabQuantumStream(ctx, header, slots, r, n, n, d, pk, sig, &pin)
		if err != nil || got.CiphertextSHA256 != innerDigest {
			t.Fatal(got, err)
		}
	})
	t.Run("signed-different-digest", func(t *testing.T) {
		stmt, err := quantum.LabEnvelopeStatement(h, slots, other)
		if err != nil {
			t.Fatal(err)
		}
		got, err := VerifyLabQuantumStream(ctx, header, slots, bytes.NewReader(capsule), n, n, other, pk, sign(stmt), &pin)
		if err != errStatement || got != (InspectionEvidence{}) {
			t.Fatal(got, err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		cancel()
		r := &countedReader{Reader: bytes.NewReader(capsule)}
		got, err := VerifyLabQuantumStream(c, header, slots, r, n, n, d, pk, sig, &pin)
		if err != errStatement || got != (InspectionEvidence{}) || r.reads != 0 {
			t.Fatal(got, err)
		}
	})
	t.Run("reader-failure", func(t *testing.T) {
		for _, r := range []io.Reader{nil, inspectionStall{}, inspectionFault{}} {
			got, err := VerifyLabQuantumStream(ctx, header, slots, r, n, n, d, pk, sig, &pin)
			if err != errStatement || got != (InspectionEvidence{}) {
				t.Fatal(got, err)
			}
		}
	})
}
