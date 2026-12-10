package seal

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"testing"
)

func TestLabStatementTrust(t *testing.T) {
	// Public deterministic fixtures only; never use these keys for real data.
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("public synthetic manifest statement")
	pk := sk.PublicKey().Bytes()
	sig, err := sk.SignDeterministic(msg, &mldsa.Options{Context: labContext})
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(pk)
	wrongFP := sha256.Sum256(other.PublicKey().Bytes())
	wrongContext, err := sk.SignDeterministic(msg, &mldsa.Options{Context: "other public context"})
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(sig)
	changed[len(changed)/2] ^= 1
	for _, tc := range []struct {
		name           string
		msg, pk, sig   []byte
		trust          *[32]byte
		valid, trusted bool
	}{
		{"valid trusted", msg, pk, sig, &fp, true, true},
		{"valid unknown", msg, pk, sig, nil, true, false},
		{"valid different trust", msg, pk, sig, &wrongFP, true, false},
		{"modified message", []byte("changed"), pk, sig, &fp, false, false},
		{"modified signature", msg, pk, changed, &fp, false, false},
		{"wrong key", msg, other.PublicKey().Bytes(), sig, &fp, false, false},
		{"wrong domain", msg, pk, wrongContext, &fp, false, false},
		{"truncated signature", msg, pk, sig[:len(sig)-1], &fp, false, false},
		{"truncated key", msg, pk[:len(pk)-1], sig, &fp, false, false},
		{"empty", nil, pk, sig, &fp, false, false},
		{"over budget", make([]byte, maxStatement+1), pk, sig, &fp, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, e := VerifyLabStatement(tc.msg, tc.pk, tc.sig, tc.trust)
			if (e == nil) != tc.valid || r.Valid != tc.valid || r.Trusted != tc.trusted {
				t.Fatal("result", r, e)
			}
			if tc.valid && r.Fingerprint != fp {
				t.Fatal("fingerprint")
			}
			if !tc.valid && r != (Result{}) {
				t.Fatal("partial result")
			}
		})
	}
}
