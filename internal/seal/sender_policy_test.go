package seal

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"testing"
)

func TestLabSenderPolicy(t *testing.T) {
	// Deterministic public laboratory seeds; never use for real identities.
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("public synthetic sender policy statement")
	pk := key.PublicKey().Bytes()
	sig, err := key.SignDeterministic(msg, &mldsa.Options{Context: labContext})
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(pk)
	other := sha256.Sum256([]byte("different synthetic pin"))
	bad := bytes.Clone(sig)
	bad[len(bad)-1] ^= 1
	unsigned := LabSenderPolicy{AllowUnsigned: true}
	unknown := LabSenderPolicy{AllowUnknown: true}
	pinned := LabSenderPolicy{Pinned: &fp, AllowUnsigned: true, AllowUnknown: true}
	for _, tc := range []struct {
		name string
		message, key, signature []byte
		policy LabSenderPolicy
		want SenderStatus
	}{
		{"default-unsigned", msg, nil, nil, LabSenderPolicy{}, SenderRejected},
		{"explicit-unsigned", msg, nil, nil, unsigned, SenderUnsigned},
		{"unknown-not-enabled", msg, pk, sig, LabSenderPolicy{}, SenderRejected},
		{"explicit-unknown", msg, pk, sig, unknown, SenderSignedUnknown},
		{"pinned-valid", msg, pk, sig, pinned, SenderSignedPinned},
		{"pinned-unsigned", msg, nil, nil, pinned, SenderRejected},
		{"pinned-mismatch", msg, pk, sig, LabSenderPolicy{Pinned: &other, AllowUnknown: true}, SenderRejected},
		{"missing-key", msg, nil, sig, unsigned, SenderRejected},
		{"missing-signature", msg, pk, nil, unsigned, SenderRejected},
		{"invalid-signature", msg, pk, bad, LabSenderPolicy{AllowUnknown: true, AllowUnsigned: true}, SenderRejected},
		{"changed-statement", []byte("changed"), pk, sig, pinned, SenderRejected},
		{"empty-statement", nil, nil, nil, unsigned, SenderRejected},
		{"oversized-statement", make([]byte, maxStatement+1), nil, nil, unsigned, SenderRejected},
		{"unsigned-not-unknown", msg, nil, nil, unknown, SenderRejected},
		{"unknown-not-unsigned", msg, pk, sig, unsigned, SenderRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VerifyLabSender(tc.message, tc.key, tc.signature, tc.policy)
			if got != tc.want {
				t.Fatal("sender status", got, err)
			}
			if tc.want == SenderRejected {
				if err != errStatement {
					t.Fatal("incorrect rejection error")
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}
