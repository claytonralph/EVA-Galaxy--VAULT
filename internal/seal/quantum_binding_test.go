package seal

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/keyschedule"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/quantum"
)

func TestLabQuantumBinding(t *testing.T) {
	ctx := context.Background()
	// Public synthetic signing fixture, not a real identity.
	signer, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil { t.Fatal(err) }
	pub := signer.PublicKey().Bytes()
	pin := sha256.Sum256(pub)
	sign := func(msg []byte) ([]byte,error) {
		return signer.SignDeterministic(msg,&mldsa.Options{Context:labContext})
	}
	h := quantum.LabHeader{Sender:pin}
	if _,err:=rand.Read(h.ArchiveID[:]);err!=nil{t.Fatal(err)}
	if _,err:=rand.Read(h.Salt[:]);err!=nil{t.Fatal(err)}
	var pubs, secrets [][]byte
	for i:=0;i<2;i++{
		k,err:=hpke.MLKEM768X25519().GenerateKey()
		if err!=nil{t.Fatal(err)}
		s,err:=k.Bytes()
		if err!=nil{t.Fatal(err)}
		p:=k.PublicKey().Bytes()
		pubs=append(pubs,p)
		secrets=append(secrets,s)
		h.Recipients=append(h.Recipients,sha256.Sum256(p))
	}
	header,err:=quantum.EncodeLabHeader(h)
	if err!=nil{t.Fatal(err)}
	digest,err:=quantum.LabHeaderDigest(h)
	if err!=nil{t.Fatal(err)}
	fileKey:=make([]byte,32)
	if _,err:=rand.Read(fileKey);err!=nil{t.Fatal(err)}
	defer clear(fileKey)
	var slots [][]byte
	for i,p:=range pubs{
		s,err:=quantum.SealLabKey(p,fileKey,quantum.LabContext{HeaderDigest:digest,Slot:uint32(i)})
		if err!=nil{t.Fatal(err)}
		slots=append(slots,s)
	}
	t.Run("two-recipient-schedule-correspondence",func(t *testing.T){
		want,err:=keyschedule.DeriveLabKey(fileKey,h.Salt[:],digest,keyschedule.Metadata,0)
		if err!=nil{t.Fatal(err)}
		for i,s:=range secrets{
			got,err:=quantum.OpenLabKey(s,slots[i],quantum.LabContext{HeaderDigest:digest,Slot:uint32(i)})
			if err!=nil||!bytes.Equal(got,fileKey){t.Fatal(err)}
			key,err:=keyschedule.DeriveLabKey(got,h.Salt[:],digest,keyschedule.Metadata,0)
			clear(got)
			if err!=nil||!bytes.Equal(key,want){t.Fatal(err)}
			clear(key)
		}
		clear(want)
	})
	// These independent laboratory payload keys intentionally do NOT establish
	// that the envelopes open the capsule. The public check is byte attestation.
	data,metadata:=make([]byte,32),make([]byte,32)
	if _,err:=rand.Read(data);err!=nil{t.Fatal(err)}
	if _,err:=rand.Read(metadata);err!=nil{t.Fatal(err)}
	capsule,err:=BuildLabCapsule(ctx,bytes.NewReader(nil),nil,nexus.RestoreBudget{},data,metadata,pub,sign)
	if err!=nil{t.Fatal(err)}
	stmt,err:=quantum.LabEnvelopeStatement(h,slots,sha256.Sum256(capsule))
	if err!=nil{t.Fatal(err)}
	sig,err:=sign(stmt)
	if err!=nil{t.Fatal(err)}
	other:=sha256.Sum256([]byte("other pin"))
	for _,tc:=range []struct{
		name string
		header []byte
		slots [][]byte
		capsule,signature []byte
		pin *[32]byte
		ok bool
	}{
		{"signed-binding",header,slots,capsule,sig,&pin,true},
		{"missing-slot",header,slots[:1],capsule,sig,&pin,false},
		{"wrong-pin",header,slots,capsule,sig,&other,false},
		{"missing-pin",header,slots,capsule,sig,nil,false},
		{"unsigned",header,slots,capsule,nil,&pin,false},
		{"wrong-header",append(bytes.Clone(header),0),slots,capsule,sig,&pin,false},
		{"reordered-slots",header,[][]byte{slots[1],slots[0]},capsule,sig,&pin,false},
		{"wrong-capsule",header,slots,append(bytes.Clone(capsule),0),sig,&pin,false},
	}{
		t.Run(tc.name,func(t *testing.T){
			got,err:=VerifyLabQuantumBinding(ctx,tc.header,tc.slots,tc.capsule,pub,tc.signature,tc.pin)
			if (err==nil)!=tc.ok||(!tc.ok&&got!=(InspectionEvidence{})){t.Fatal(got,err)}
			if tc.ok&&got.SignerFingerprint!=pin{t.Fatal(got)}
		})
	}
}
