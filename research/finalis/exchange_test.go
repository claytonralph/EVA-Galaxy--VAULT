//go:build go1.27 && nx2portable && finalis_lab

package main

import (
	"crypto/hpke"
	"crypto/sha256"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
	"testing"
)

func TestExchangeRejectsPublishedFixtureContacts(t *testing.T) {
	r := sha256.Sum256([]byte("VTM LABS PUBLIC TEST IDENTITY / X.VI / recipient-alpha"))
	s := sha256.Sum256([]byte("VTM LABS PUBLIC TEST IDENTITY / X.VI / sender-alpha"))
	pub, e := hpke.MLKEM768X25519().NewPrivateKey(r[:])
	if e != nil {
		t.Fatal(e)
	}
	signer, e := nx.NewSigner(s[:])
	if e != nil {
		t.Fatal(e)
	}
	if _, e = (contact{contactSchema, pub.PublicKey().Bytes(), signer.Public()}).validate(); e == nil {
		t.Fatal("public fixture accepted as private exchange contact")
	}
}
