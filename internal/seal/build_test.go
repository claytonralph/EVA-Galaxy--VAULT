package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

func TestLabCapsuleBuilder(t *testing.T) {
	ctx := context.Background()
	// Public laboratory signing seed, never a real identity.
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	fp := sha256.Sum256(pk)
	sign := func(msg []byte) ([]byte, error) {
		return sk.SignDeterministic(msg, &mldsa.Options{Context: labContext})
	}
	keys := func(t *testing.T) ([]byte, []byte) {
		t.Helper()
		d, m := make([]byte, 32), make([]byte, 32)
		if _, err := rand.Read(d); err != nil {
			t.Fatal(err)
		}
		if _, err := rand.Read(m); err != nil {
			t.Fatal(err)
		}
		return d, m
	}
	entry := func(path string, p []byte) nexus.ContentEntry {
		return nexus.ContentEntry{PlannedEntry: nexus.PlannedEntry{Entry: nexus.Entry{Path: path}, Bytes: uint64(len(p))}, Digest: sha256.Sum256(p)}
	}
	dir := nexus.ContentEntry{PlannedEntry: nexus.PlannedEntry{Entry: nexus.Entry{Path: "dir", Directory: true}}}
	a := []byte("public synthetic file one")
	b := []byte("public synthetic file two")
	entries := []nexus.ContentEntry{dir, entry("dir/private-name.txt", a), entry("empty", nil), entry("second", b)}
	payload := append(bytes.Clone(a), b...)
	budget := nexus.RestoreBudget{Entries: 4, TotalBytes: uint64(len(payload)), FileBytes: uint64(len(a))}
	for _, tc := range []struct {
		name string
		entries []nexus.ContentEntry
		source []byte
		budget nexus.RestoreBudget
		ok bool
	}{
		{"multi-file", entries, payload, budget, true},
		{"empty", nil, nil, nexus.RestoreBudget{}, true},
		{"short", entries, payload[:len(payload)-1], budget, false},
		{"extra", entries, append(bytes.Clone(payload), 0), budget, false},
		{"wrong-content", entries, bytes.Repeat([]byte{7}, len(payload)), budget, false},
		{"budget", entries, payload, nexus.RestoreBudget{}, false},
		{"multi-record", []nexus.ContentEntry{entry("large", bytes.Repeat([]byte{3}, (1<<20)+1))}, bytes.Repeat([]byte{3}, (1<<20)+1), nexus.RestoreBudget{Entries:1, TotalBytes:(1<<20)+1, FileBytes:(1<<20)+1}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, m := keys(t)
			out, err := BuildLabCapsule(ctx, bytes.NewReader(tc.source), tc.entries, tc.budget, d, m, pk, sign)
			if (err == nil) != tc.ok || (!tc.ok && out != nil) {
				t.Fatal(err)
			}
			if !tc.ok {
				return
			}
			if v, err := VerifyLabCapsule(ctx, bytes.NewReader(out), d, m, &fp, tc.budget); err != nil || v.Entries != len(tc.entries) || v.Transcript.PlaintextBytes != uint64(len(tc.source)) {
				t.Fatal(v, err)
			}
			if _, err := InspectLabCapsule(ctx, bytes.NewReader(out), &fp, MaxLabInspectionBytes); err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(out, []byte("dir/private-name.txt")) || bytes.Contains(out, a) {
				t.Fatal("unexpected public fixture representation")
			}
			if v, err := VerifyLabCapsule(ctx, bytes.NewReader(out), m, d, &fp, tc.budget); err == nil || v != (BundleEvidence{}) {
				t.Fatal("incorrect keys accepted")
			}
		})
	}
	for _, tc := range []struct {
		name string
		sign func([]byte) ([]byte,error)
	}{
		{"signer-error", func([]byte)([]byte,error){return nil, errors.New("fixture failure")}},
		{"invalid-signature", func([]byte)([]byte,error){return make([]byte,3309),nil}},
	} {
		t.Run(tc.name,func(t *testing.T){
			d,m:=keys(t)
			if out,err:=BuildLabCapsule(ctx,bytes.NewReader(payload),entries,budget,d,m,pk,tc.sign);err==nil||out!=nil{
				t.Fatal("invalid signing result admitted")
			}
		})
	}
	t.Run("equal-keys",func(t *testing.T){
		d,_:=keys(t)
		if out,err:=BuildLabCapsule(ctx,strings.NewReader(""),nil,nexus.RestoreBudget{},d,d,pk,sign);err==nil||out!=nil{t.Fatal("equal keys admitted")}
	})
	t.Run("cancelled",func(t *testing.T){
		d,m:=keys(t)
		c,cancel:=context.WithCancel(ctx)
		cancel()
		if out,err:=BuildLabCapsule(c,io.LimitReader(bytes.NewReader(payload),int64(len(payload))),entries,budget,d,m,pk,sign);err==nil||out!=nil{t.Fatal("cancelled build admitted")}
	})
}
