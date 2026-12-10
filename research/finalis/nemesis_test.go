//go:build go1.27 && nx2portable && finalis_lab

package main

import (
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"testing"
)

func TestReqFinalisUsesSharedLimiter(t *testing.T) {
	l, err := limiter()
	if err != nil || l != credential.SharedLimiter() {
		t.Fatal("FINALIS must use the process-wide limiter")
	}
	p := credential.ArgonProfile{MemoryKiB: 262144, Passes: 3, Lanes: 4}
	pw, err := credential.PreparePassword([]byte("public test password"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pw)
	s, err := credential.NewSealer(l, credential.CreateParams{Mode: credential.Personal, Revision: 1, ChunkCount: 1, Argon: p}, []credential.Factors{{Password: pw}}, policy(credential.Personal))
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.Finish()
	if err != nil {
		t.Fatal(err)
	}
	sch, err := credential.OpenLab(l, h, credential.Factors{Password: pw}, policy(credential.Personal))
	if err != nil {
		t.Fatal(err)
	}
	sch.Close()
	if ops, mem := l.InUse(); ops != 0 || mem != 0 {
		t.Fatal("leaked limiter reservation")
	}
}
