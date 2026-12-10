//go:build go1.27

package nemesis

import (
	"bytes"
	"crypto/hpke"
	"errors"
	"testing"

	"golang.org/x/crypto/argon2"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// NEM-A1-01. Requirement: AC-16 / VAULT-PW-1. A Core that records
// password_policy = 1 (VAULT-PW-1) must only ever be created from a password
// that is the exact output of PreparePassword. credential.NewSealer (and
// OpenLab) accept any 1..1024 raw bytes and still stamp policy byte 1.
// Consequence: an integrator that forgets PreparePassword creates archives
// that the VAULT-PW-1 opening path can never open (NFD input), or that no
// conforming opener can open at all (invalid UTF-8, controls).
func TestReqSealerRejectsUnpreparedPassword(t *testing.T) {
	cases := map[string][]byte{
		"NFD (e + U+0301)":       []byte("café secret"),
		"invalid UTF-8":          {0xff, 0xfe, 0xfd, 0x41},
		"NUL control":            []byte("pass\x00word"),
		"non-ASCII space U+3000": []byte("pass　word"),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			canon, perr := credential.PreparePassword(raw)
			if perr == nil && bytes.Equal(canon, raw) {
				t.Skip("input is already canonical")
			}
			s, err := credential.NewSealer(limiter(t), credential.CreateParams{Mode: credential.Personal, Revision: 1, ChunkCount: 1, Argon: argon64},
				[]credential.Factors{{Password: raw}}, policy(credential.Personal))
			if err != nil {
				return // requirement met: non-canonical password refused at creation
			}
			h, _ := s.Finish()
			if h.PasswordPolicy != credential.PasswordPolicyID {
				t.Fatalf("unexpected policy byte %d", h.PasswordPolicy)
			}
			outcome := "VAULT-PW-1 rejects this input: no conforming opener can ever open the archive"
			if perr == nil {
				_, oerr := credential.OpenLab(limiter(t), reDecode(t, h), credential.Factors{Password: canon}, policy(credential.Personal))
				outcome = "VAULT-PW-1 opener gets " + oerr.Error()
			}
			t.Errorf("DEFECT: NewSealer accepted a non-canonical password and recorded password_policy=VAULT-PW-1; %s", outcome)
		})
	}
}

// NEM-A1-02. Characterisation (THREAT-MODEL: weak passwords out of scope;
// PO-7 open). The public Core alone is a complete offline password verifier:
// Tcom = Expand(Argon2id(pw), "com|" || slotCtx) is computable from public
// bytes. No ciphertext, signature or second slot is needed, and VAULT-PW-1
// imposes no minimum length or strength (a 1-character password is accepted).
func TestDemoPersonalCoreIsOfflinePasswordVerifier(t *testing.T) {
	if _, err := credential.PreparePassword([]byte("7")); err != nil {
		t.Fatalf("1-character password refused (no longer reproducible): %v", err)
	}
	secret := "dragon7"
	h := reDecode(t, seal(t, credential.Personal, credential.Factors{Password: prepared(t, secret)}))
	dictionary := []string{"password", "123456", "letmein", "dragon7", "qwerty"}
	s := &h.Slots[0]
	for i, guess := range dictionary {
		ks := argon2.IDKey(prepared(t, guess), s.Salt[:], s.Argon.Passes, s.Argon.MemoryKiB, s.Argon.Lanes, 32)
		if bytes.Equal(tcomFor(h, 0, ks), s.Tcom[:]) {
			t.Logf("EVIDENCE: password %q recovered offline from the %d-byte public Core after %d Argon2id(64 MiB, t=3) evaluations; no ciphertext used", guess, len(h.Encode()), i+1)
			if guess != secret {
				t.Fatal("false positive")
			}
			return
		}
	}
	t.Fatal("offline verifier not reproduced")
}

// NEM-A1-03. Characterisation of PO-2 (FORTRESS partial compromise).
// A holder of the recipient private key computes e from the public
// encapsulation and then tests password guesses offline against Tcom.
// FORTRESS therefore degrades to "PERSONAL strength" against a key holder,
// and to QUANTUM strength against a password holder. This is the expected
// AND semantics, but it must be stated as the actual security claim.
func TestDemoFortressKeyHolderOfflinePasswordSearch(t *testing.T) {
	sk := recipientKey(t, "fortress")
	secret := "Tr0ub4dor"
	h := reDecode(t, seal(t, credential.Fortress, credential.Factors{Password: prepared(t, secret), Recipient: sk.PublicKey()}))
	s := &h.Slots[0]
	_, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
	r, err := hpke.NewRecipient(s.Enc, sk, kdf, aead, slotInfo(h, 0))
	if err != nil {
		t.Fatal(err)
	}
	e, err := r.Export("EGVAULT slot key v2", 32)
	if err != nil {
		t.Fatal(err)
	}
	for i, guess := range []string{"hunter2", "Tr0ub4dor", "correct horse"} {
		pwKey := argon2.IDKey(prepared(t, guess), s.Salt[:], s.Argon.Passes, s.Argon.MemoryKiB, s.Argon.Lanes, 32)
		if bytes.Equal(tcomFor(h, 0, extract(e, pwKey)), s.Tcom[:]) {
			t.Logf("EVIDENCE: FORTRESS password %q recovered offline by the recipient-key holder after %d guesses (PO-2)", guess, i+1)
			return
		}
	}
	t.Fatal("not reproduced")
}

// NEM-A1-04. Requirement A6 / AM-4 (mandatory FORTRESS combined credential):
// no single-factor route, no wrong-factor route, no mode relabelling route.
func TestReqFortressRequiresBothFactors(t *testing.T) {
	sk := recipientKey(t, "fortress-and")
	other := recipientKey(t, "fortress-other")
	pw := prepared(t, "fortress password")
	h := reDecode(t, seal(t, credential.Fortress, credential.Factors{Password: pw, Recipient: sk.PublicKey()}))
	type tc struct {
		name string
		f    credential.Factors
		want error
	}
	for _, c := range []tc{
		{"password only", credential.Factors{Password: pw}, credential.ErrAdmission},
		{"key only", credential.Factors{Private: sk}, credential.ErrAdmission},
		{"right key, wrong password", credential.Factors{Password: prepared(t, "fortress passworD"), Private: sk}, credential.ErrCredential},
		{"right password, wrong key", credential.Factors{Password: pw, Private: other}, credential.ErrCredential},
		{"right password, right key", credential.Factors{Password: pw, Private: sk}, nil},
	} {
		s, err := credential.OpenLab(limiter(t), h, c.f, policy(credential.Fortress))
		if !errors.Is(err, c.want) && !(c.want == nil && err == nil) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
		if s != nil {
			s.Close()
		}
	}
	// Local policy must decide the mode: a FORTRESS Core opened under a
	// PERSONAL or QUANTUM policy is refused before any credential work.
	for _, m := range []credential.Mode{credential.Personal, credential.Quantum} {
		if _, err := credential.OpenLab(limiter(t), h, credential.Factors{Password: pw, Private: sk}, policy(m)); !errors.Is(err, credential.ErrAdmission) {
			t.Errorf("FORTRESS Core admitted under %s policy: %v", modeName(m), err)
		}
	}
	// Relabelling the mode byte (and every slot type byte) to PERSONAL must
	// not yield a PERSONAL Core that opens with the password alone.
	b := h.Encode()
	b[10] = byte(credential.Personal)
	if _, err := credential.Decode(b); err == nil {
		t.Error("FORTRESS Core relabelled to PERSONAL decoded")
	}
	// Transplant the FORTRESS slot's Argon2id fields, Tcom and wrap into a
	// PERSONAL slot of the same archive identity: the password alone must fail.
	ph := *h
	ph.Mode, ph.Slots = credential.Personal, []credential.Slot{h.Slots[0]}
	ph.Slots[0].Type, ph.Slots[0].Enc, ph.Slots[0].RecipFP = credential.Personal, nil, [32]byte{}
	pd, err := credential.Decode(ph.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := credential.OpenLab(limiter(t), pd, credential.Factors{Password: pw}, policy(credential.Personal)); !errors.Is(err, credential.ErrCredential) {
		t.Errorf("transplanted FORTRESS slot opened with password only: %v", err)
	}
}

// NEM-A1-05. Requirement AM-5 consistency: every Argon2id profile that
// Admit accepts must be openable by the limiter configuration the shipped
// FINALIS harness uses (research/finalis/main.go limiter(): NewLimiter(1,
// 262144)). The 256 MiB profile reserves 256 MiB + 2 MiB margin, so the
// FINALIS limiter refuses every 256 MiB archive and creation.
func TestReqFinalisLimiterAdmitsEveryAdmittedProfile(t *testing.T) {
	fin := credential.SharedLimiter() // updated to current FINALIS limiter; direct backend test also added
	p256 := credential.ArgonProfile{MemoryKiB: 262144, Passes: 3, Lanes: 4}
	s, err := credential.NewSealer(fin, credential.CreateParams{Mode: credential.Personal, Revision: 1, ChunkCount: 1, Argon: p256},
		[]credential.Factors{{Password: prepared(t, "x")}}, policy(credential.Personal))
	if err != nil {
		t.Errorf("DEFECT: admitted 256 MiB profile refused by the FINALIS limiter (%v): Admit and limiter sizing disagree", err)
		return
	}
	s.Abort()
}

// NEM-A1-06. Characterisation (K6/partitioning, A2). A hostile, correctly
// signed PERSONAL Core can carry up to 8 slots, each committing to a
// different guessed password. One opening attempt by the victim answers "is
// the victim's password among these 8 guesses" through success/failure.
// Bounded (8 per attempt) and requires a pinned sender, so LOW.
func TestDemoMultiSlotPasswordGuessOracle(t *testing.T) {
	guesses := []string{"a1", "b2", "c3", "victim-pw", "e5", "f6", "g7", "h8"}
	fs := make([]credential.Factors, len(guesses))
	for i, g := range guesses {
		fs[i] = credential.Factors{Password: prepared(t, g)}
	}
	s, err := credential.NewSealer(limiter(t), credential.CreateParams{Mode: credential.Personal, Revision: 1, ChunkCount: 1, Argon: argon64}, fs, policy(credential.Personal))
	if err != nil {
		t.Fatal(err)
	}
	h, _ := s.Finish()
	sch, err := credential.OpenLab(limiter(t), reDecode(t, h), credential.Factors{Password: prepared(t, "victim-pw")}, policy(credential.Personal))
	if err != nil {
		t.Fatal("oracle not reproduced")
	}
	sch.Close()
	t.Log("EVIDENCE: one victim opening tested 8 attacker-chosen password guesses at once")
}

// Follow-up: enforce the same boundary for both password-bearing modes on
// both creation and opening, including inputs that normalise successfully.
func TestReqPasswordPreparationBothModes(t *testing.T) {
	for _, mode := range []credential.Mode{credential.Personal, credential.Fortress} {
		raw := []byte("cafe\u0301 secret")
		good := prepared(t, string(raw))
		create := credential.Factors{Password: good}
		open := credential.Factors{Password: good}
		if mode == credential.Fortress {
			sk := recipientKey(t, "preparation-boundary")
			create.Recipient = sk.PublicKey()
			open.Private = sk
		}
		p := credential.CreateParams{Mode: mode, Revision: 1, ChunkCount: 1, Argon: argon64}
		s, err := credential.NewSealer(limiter(t), p, []credential.Factors{create}, policy(mode))
		if err != nil {
			t.Fatal(err)
		}
		h, err := s.Finish()
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range [][]byte{raw, {0xff}, []byte("pass\x00word"), []byte("pass\u3000word")} {
			cf := create
			cf.Password = bad
			if s, err := credential.NewSealer(limiter(t), p, []credential.Factors{cf}, policy(mode)); err == nil {
				s.Abort()
				t.Fatal("unprepared creation accepted")
			}
			of := open
			of.Password = bad
			if sch, err := credential.OpenLab(limiter(t), reDecode(t, h), of, policy(mode)); !errors.Is(err, credential.ErrAdmission) {
				if sch != nil {
					sch.Close()
				}
				t.Fatalf("unprepared opening: %v", err)
			}
		}
		sch, err := credential.OpenLab(limiter(t), reDecode(t, h), open, policy(mode))
		if err != nil {
			t.Fatal(err)
		}
		sch.Close()
	}
}
