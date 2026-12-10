package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/quantum"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestLabQuantumContainer(t *testing.T) {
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
	wire := []byte("public synthetic ciphertext inspection fixture")
	innerDigest := sha256.Sum256(wire)
	meta := bytes.Repeat([]byte{7}, 64)
	capsule := capsuleFixture(meta, pk, sign(privateStatement(meta, innerDigest)), innerDigest, wire)
	h := quantum.LabHeader{
		ArchiveID: sha256.Sum256([]byte("container archive")),
		Salt: sha256.Sum256([]byte("container salt")),
		Sender: pin,
		Recipients: [][32]byte{sha256.Sum256([]byte("recipient"))},
	}
	header, err := quantum.EncodeLabHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	p := quantum.LabContainerPrefix{
		Header: header, Envelopes: [][]byte{make([]byte, quantum.LabEnvelopeBytes)},
		CapsuleBytes: int64(len(capsule)), CapsuleDigest: sha256.Sum256(capsule), PublicKey: pk,
	}
	statement, err := quantum.LabEnvelopeStatement(h, p.Envelopes, p.CapsuleDigest)
	if err != nil {
		t.Fatal(err)
	}
	p.Signature = sign(statement)
	prefix, err := quantum.EncodeLabContainerPrefix(p, MaxLabQuantumCapsuleBytes, MaxLabQuantumContainerBytes)
	if err != nil {
		t.Fatal(err)
	}
	container := append(bytes.Clone(prefix), capsule...)
	other := sha256.Sum256([]byte("unknown"))
	for _, tc := range []struct {
		name string
		data []byte
		budget int64
		pin *[32]byte
		ok bool
	}{
		{"complete", container, int64(len(container)), &pin, true},
		{"missing-payload", prefix, int64(len(container)), &pin, false},
		{"truncated", container[:len(container)-1], int64(len(container)), &pin, false},
		{"trailing", append(bytes.Clone(container), 0), int64(len(container))+1, &pin, false},
		{"budget", container, int64(len(container))-1, &pin, false},
		{"hard-cap", container, MaxLabQuantumContainerBytes+1, &pin, false},
		{"unknown-sender", container, int64(len(container)), &other, false},
		{"missing-pin", container, int64(len(container)), nil, false},
	}{
		t.Run(tc.name, func(t *testing.T){
			got,err:=InspectLabQuantumContainer(ctx,bytes.NewReader(tc.data),tc.budget,tc.pin)
			if (err==nil)!=tc.ok||(!tc.ok&&got!=(InspectionEvidence{})){t.Fatal(got,err)}
			if tc.ok&&(got.CiphertextSHA256!=innerDigest||got.SignerFingerprint!=pin){t.Fatal(got)}
		})
	}
	t.Run("segmented",func(t *testing.T){
		got,err:=InspectLabQuantumContainer(ctx,capsuleShortReader{bytes.NewReader(container)},int64(len(container)),&pin)
		if err!=nil||got.CiphertextSHA256!=innerDigest{t.Fatal(got,err)}
	})
	t.Run("invalid-signature-before-payload",func(t *testing.T){
		bad:=bytes.Clone(container)
		bad[len(prefix)-1]^=1
		r:=bytes.NewReader(bad)
		got,err:=InspectLabQuantumContainer(ctx,r,int64(len(bad)),&pin)
		if err!=errStatement||got!=(InspectionEvidence{})||r.Len()!=len(capsule){t.Fatal(got,err,r.Len())}
	})

	t.Run("admitted-inspection-releases", func(t *testing.T) {
		pool := resource.NewAdmission(resource.Limits{Operations:1, Bytes:uint64(len(container))})
		for _, data := range [][]byte{container[:len(container)-1], container} {
			got,err := InspectLabQuantumAdmitted(ctx,pool,bytes.NewReader(data),int64(len(container)),&pin)
			ok := len(data)==len(container)
			if (err==nil)!=ok || (!ok && got!=(InspectionEvidence{})) || pool.Used()!=(resource.Limits{}) {
				t.Fatal(got,err,pool.Used())
			}
		}
	})
	t.Run("admission-rejection-before-read", func(t *testing.T) {
		pool := resource.NewAdmission(resource.Limits{Operations:1, Bytes:uint64(len(container))})
		release,err:=pool.TryReserve(ctx,uint64(len(container)))
		if err!=nil{t.Fatal(err)}
		defer release()
		r:=bytes.NewReader(container)
		got,err:=InspectLabQuantumAdmitted(ctx,pool,r,int64(len(container)),&pin)
		if err!=errStatement || got!=(InspectionEvidence{}) || r.Len()!=len(container) {
			t.Fatal(got,err,r.Len())
		}
		release()
		if got,err:=InspectLabQuantumAdmitted(ctx,pool,r,int64(len(container)),&pin);err!=nil||got.CiphertextSHA256!=innerDigest{t.Fatal(got,err)}
	})
	t.Run("admission-invalid-budget", func(t *testing.T) {
		pool := resource.NewAdmission(resource.Limits{Operations:1, Bytes:uint64(len(container))})
		for _, limit := range []int64{0,-1,int64(len(container))+1,MaxLabQuantumContainerBytes+1} {
			r:=bytes.NewReader(container)
			got,err:=InspectLabQuantumAdmitted(ctx,pool,r,limit,&pin)
			if err!=errStatement||got!=(InspectionEvidence{})||r.Len()!=len(container)||pool.Used()!=(resource.Limits{}){t.Fatal(got,err,r.Len())}
		}
	})
}
