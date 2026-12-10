//go:build go1.27

package credential

// TRINITY II FAIL-CLOSED REVIEW regression tests, adapted in TRINITY III to
// the A1 primitives (slotInfo/slotCtx, Tcom, zero-nonce wrap, Commit). The
// attack and the assertions are unchanged.

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"testing"
)

func TestAuditMalformedKEMFailsClosed(t *testing.T) {
	kem, kdf, aead := suite()
	recipient, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{ExpectedMode: Quantum, MaxSlots: 1, MaxWorkKiBPasses: MaxOperationWorkKiBPasses}
	lim, err := NewLimiter(1, 65536)
	if err != nil {
		t.Fatal(err)
	}
	key, valid, err := newLabForTest(lim, CreateParams{Mode: Quantum, Revision: 1}, []Factors{{Recipient: recipient.PublicKey()}}, policy)
	if err != nil {
		t.Fatal(err)
	}
	good, err := openFileKey(lim, valid, Factors{Private: recipient}, policy)
	if err != nil || !bytes.Equal(good, key) {
		t.Fatal("valid control failed", err)
	}
	if _, err := openFileKey(lim, valid, Factors{Private: other}, policy); err == nil {
		t.Fatal("wrong recipient accepted for genuine control")
	}
	h := &Header{Mode: Quantum, Revision: 1, ChunkBytes: ChunkBytes, Slots: []Slot{{Type: Quantum, Enc: make([]byte, XWingEncBytes)}}}
	rand.Read(h.ArchiveID[:])
	s := &h.Slots[0]
	if _, err := hpke.NewRecipient(s.Enc, recipient, kdf, aead, sliceOf(h.slotInfo(0))); err == nil {
		t.Fatal("expected actual HPKE rejection")
	}
	ctx := h.slotCtx(0)
	kenc, tcom := wrapKeys(make([]byte, 32), ctx) // the publicly predictable dummy KS
	copy(s.Tcom[:], tcom)
	copy(s.Wrapped[:], gcm(kenc).Seal(nil, zeroNonce[:], key, ctx[:]))
	copy(h.Commitment[:], commitOf(h, key))
	decoded, err := Decode(h.Encode())
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	testHookAEADOpen = func() { calls++ }
	defer func() { testHookAEADOpen = nil }()
	// TRINITY III: the public check now refuses this header as class P before
	// any credential work.
	if got, err := openFileKey(lim, decoded, Factors{Private: other}, policy); got != nil || err != ErrAdmission || calls != 0 {
		t.Fatal("small-order encapsulation not refused publicly", err, calls)
	}
	// The original runtime fail-closed path, behind the public check:
	skipEncapsulationCheck = true
	defer func() { skipEncapsulationCheck = false }()
	got, err := openFileKey(lim, decoded, Factors{Private: other}, policy)
	if err == nil && bytes.Equal(got, key) {
		t.Fatal("malformed encapsulation accepted via public fallback key")
	}
	if got != nil || err != ErrCredential || calls != 0 {
		t.Fatal("invalid rejection or unexpected unwrap", err, calls)
	}
}

func TestAuditClosedSchedule(t *testing.T) {
	h := &Header{Revision: 1, ChunkBytes: ChunkBytes}
	k := make([]byte, 32)
	rand.Read(k)
	s, err := newSchedule(k, h, PurposeOpen)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s.Close()
	if c, m, err := s.CapsuleKeys(); err == nil || c != nil || m != nil {
		t.Fatal("closed schedule still derives keys")
	}
}
