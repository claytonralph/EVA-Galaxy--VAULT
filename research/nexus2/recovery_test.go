//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// Recovery credential study, option R1 (review/NEXUS-II-RECOVERY-CREDENTIAL-STUDY.md):
// a recovery is an ADDITIONAL, COMPLETE FORTRESS slot with its own factor pair
// (generated high-entropy recovery code + independent offline X-Wing key).
// It uses only the existing A1 multi-slot mechanism under policy F0; no new
// cryptography, slot type or code path.

// recoveryCode returns 26 symbols from a 31-symbol alphabet (26·log2 31 ≈ 128.8 bits) in the
// VAULT-PW-1 repertoire, grouped for transcription.
func recoveryCode(t testing.TB) string {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // 31 symbols, no 0/O/1/I/L
	var b [26]byte
	var out []byte
	for i := range b {
		var r [1]byte
		for {
			rand.Read(r[:])
			if int(r[0]) < 248 { // 248 = 8*31: unbiased
				break
			}
		}
		if i > 0 && i%5 == 0 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(r[0])%31])
	}
	return string(out)
}

func TestRecoverySlotPreservesFortressAnd(t *testing.T) {
	primary, _ := hpke.MLKEM768X25519().GenerateKey()
	offline, _ := hpke.MLKEM768X25519().GenerateKey() // recovery key, kept offline
	attacker, _ := hpke.MLKEM768X25519().GenerateKey()
	code := recoveryCode(t)
	if len(code) != 31 {
		t.Fatal("code format", code)
	}
	pwP, pwR := pw(t, "everyday fortress password"), pw(t, code)
	sp := SealParams{Limiter: limiter(t), Mode: credential.Fortress, Policy: policy(credential.Fortress), Argon: a64, Revision: 1,
		Factors: []credential.Factors{
			{Password: pwP, Recipient: primary.PublicKey()}, // slot 0: everyday
			{Password: pwR, Recipient: offline.PublicKey()}, // slot 1: recovery kit
		}}
	src := smallSource()
	plan, err := PlanArchive(context.Background(), src, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	res, err := Write(context.Background(), &buf, plan, sp, signer(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Header.Slots) != 2 || res.Header.Slots[1].Type != credential.Fortress {
		t.Fatal("recovery slot is not a FORTRESS slot (policy F0)")
	}
	archive := buf.Bytes()
	type try struct {
		name string
		f    credential.Factors
		ok   bool
	}
	matrix := []try{
		{"everyday pair", credential.Factors{Password: pwP, Private: primary}, true},
		{"recovery kit pair", credential.Factors{Password: pwR, Private: offline}, true},
		// Partial compromise: one factor from each slot never combines.
		{"everyday password + recovery key", credential.Factors{Password: pwP, Private: offline}, false},
		{"recovery code + everyday key", credential.Factors{Password: pwR, Private: primary}, false},
		// One correct factor plus a wrong one.
		{"everyday password + attacker key", credential.Factors{Password: pwP, Private: attacker}, false},
		{"recovery code + attacker key", credential.Factors{Password: pwR, Private: attacker}, false},
		{"wrong password + everyday key", credential.Factors{Password: pw(t, "guess"), Private: primary}, false},
		{"wrong code + recovery key", credential.Factors{Password: pw(t, recoveryCode(t)), Private: offline}, false},
	}
	for _, c := range matrix {
		st := newMemStage()
		_, err := extractBytes(t, context.Background(), archive, c.f, credential.Fortress, nil, st)
		if c.ok && (err != nil || !bytes.Equal(st.files["e.txt"], []byte("hello"))) {
			t.Errorf("%s: should open: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, credential.ErrCredential) {
			t.Errorf("%s: must fail with class C, got %v", c.name, err)
		}
	}
	// Single-factor opening is not expressible for a FORTRESS archive: the
	// factor shape is checked against the declared mode before any work.
	for _, f := range []credential.Factors{{Password: pwR}, {Private: offline}} {
		if _, err := extractBytes(t, context.Background(), archive, f, credential.Fortress, nil, newMemStage()); err == nil {
			t.Error("single factor opened a FORTRESS archive")
		}
	}
	// A recovery slot cannot be a PERSONAL or QUANTUM slot inside a FORTRESS
	// archive (policy F0 is structural: mixing slot types is not encodable).
	for _, mixed := range []credential.Factors{{Password: pwR}, {Recipient: offline.PublicKey()}} {
		bad := sp
		bad.Factors = []credential.Factors{{Password: pwP, Recipient: primary.PublicKey()}, mixed}
		if _, err := Write(context.Background(), new(bytes.Buffer), plan, bad, signer(t)); err == nil {
			t.Error("weaker recovery slot accepted in a FORTRESS archive")
		}
	}
}
