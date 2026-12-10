//go:build go1.27

package nemesis

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// Independent re-implementation of the A1 contexts from
// specification/CREDENTIAL-CORE-LAB-04.md §3, written from the document,
// not copied from internal/credential. Used for offline-verifier evidence.

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func modeName(m credential.Mode) string {
	switch m {
	case credential.Personal:
		return "PERSONAL"
	case credential.Quantum:
		return "QUANTUM"
	case credential.Fortress:
		return "FORTRESS"
	}
	return ""
}

func slotInfo(h *credential.Header, i int) []byte {
	s := &h.Slots[i]
	d := sha256.New()
	d.Write([]byte("EGVAULT slot info v2|" + credential.SuiteString + "|" + modeName(h.Mode) + "|" + modeName(s.Type) + "|"))
	d.Write(h.ArchiveID[:])
	d.Write(u32(uint32(i)))
	if s.Type != credential.Quantum {
		d.Write(s.Salt[:])
		d.Write(u32(s.Argon.Passes))
		d.Write(u32(s.Argon.MemoryKiB))
		d.Write([]byte{s.Argon.Lanes})
	} else {
		d.Write(u32(0))
		d.Write(u32(0))
		d.Write([]byte{0})
	}
	if s.Type != credential.Personal {
		d.Write(s.RecipFP[:])
	}
	return d.Sum(nil)
}

func slotCtx(h *credential.Header, i int) []byte {
	d := sha256.New()
	d.Write([]byte("EGVAULT slot ctx v2|"))
	d.Write(slotInfo(h, i))
	d.Write(h.Slots[i].Enc)
	return d.Sum(nil)
}

func expand(prk []byte, info string) []byte {
	k, err := hkdf.Expand(sha256.New, prk, info, 32)
	if err != nil {
		panic(err)
	}
	return k
}

func extract(salt, ikm []byte) []byte {
	k, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		panic(err)
	}
	return k
}

func tcomFor(h *credential.Header, i int, ks []byte) []byte {
	return expand(ks, "com|"+string(slotCtx(h, i)))
}

func recipientKey(t testing.TB, label string) hpke.PrivateKey {
	t.Helper()
	seed := sha256.Sum256([]byte("NEMESIS synthetic recipient / " + label))
	k, err := hpke.MLKEM768X25519().NewPrivateKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func policy(m credential.Mode) credential.Policy {
	return credential.Policy{ExpectedMode: m, MaxSlots: credential.MaxSlots, MaxMemoryKiB: 262144, MaxWorkKiBPasses: credential.MaxOperationWorkKiBPasses}
}

func limiter(t testing.TB) *credential.Limiter {
	t.Helper()
	l, err := credential.NewLimiter(2, 1<<19)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

var argon64 = credential.ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}

func prepared(t testing.TB, s string) []byte {
	t.Helper()
	p, err := credential.PreparePassword([]byte(s))
	if err != nil {
		t.Fatalf("PreparePassword(%q): %v", s, err)
	}
	return p
}

// seal creates a Core of the given mode with one slot and returns it.
func seal(t testing.TB, mode credential.Mode, f credential.Factors) *credential.Header {
	t.Helper()
	s, err := credential.NewSealer(limiter(t), credential.CreateParams{Mode: mode, Revision: 1, ChunkCount: 1, Argon: argon64}, []credential.Factors{f}, policy(mode))
	if err != nil {
		t.Fatalf("NewSealer: %v", err)
	}
	h, err := s.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func reDecode(t testing.TB, h *credential.Header) *credential.Header {
	t.Helper()
	d, err := credential.Decode(h.Encode())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

var _ = bytes.Equal
