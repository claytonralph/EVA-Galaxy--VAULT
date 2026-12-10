//go:build go1.27

package credential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"sync"

	"golang.org/x/crypto/argon2"
)

// ErrCredential is the single class-C outcome (ABSOLUTE III 06 §1, AC-6):
// wrong password, wrong recipient key, failed or malformed decapsulation,
// Tcom mismatch, unwrap failure and Commit mismatch all return it. Equal
// error identity is NOT equal timing; see the TRINITY III timing evidence.
var ErrCredential = errors.New("credential rejected")

var errCreate = errors.New("credential core creation refused")

// Factors are the credentials for one slot (creation) or one opening attempt.
// Password must already be the output of PreparePassword.
type Factors struct {
	Password  []byte
	Recipient hpke.PublicKey  // creation
	Private   hpke.PrivateKey // opening
}

// A1 registered HKDF labels (prefix-free set, AM-2):
//
//	PRK_FK salt  "EGVAULT FK v2"
//	Expand(PRK_FK, "commit|" ‖ CoreFull)   Commit
//	Expand(PRK_FK, "chunk|"  ‖ contentCtx) content transcript key
//	Expand(PRK_FK, "meta|"   ‖ contentCtx) encrypted metadata key (CR-1 "meta")
//	Expand(KS,     "enc|"    ‖ slotCtx)    Kenc
//	Expand(KS,     "com|"    ‖ slotCtx)    Tcom
//	HPKE export context "EGVAULT slot key v2"
const (
	labelFKSalt   = "EGVAULT FK v2"
	labelCommit   = "commit|"
	labelChunk    = "chunk|"
	labelMeta     = "meta|"
	labelEnc      = "enc|"
	labelCom      = "com|"
	exportContext = "EGVAULT slot key v2"
)

func suite() (hpke.KEM, hpke.KDF, hpke.AEAD) {
	// AES-256-GCM suite ID, used for Export only (A1, ABSOLUTE III 05 §4).
	return hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
}

// expand32 is HKDF-Expand-SHA256 with a 32-byte PRK, 32-byte output.
func expand32(prk []byte, label string, ctx []byte) []byte {
	if len(prk) != 32 {
		panic("credential: non-32-byte HKDF key") // AM-2: never padded or hashed
	}
	k, err := hkdf.Expand(sha256.New, prk, label+string(ctx), 32)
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

func prkFK(fk []byte) []byte {
	if len(fk) != FileKeyBytes {
		panic("credential: non-32-byte FK")
	}
	return extract([]byte(labelFKSalt), fk)
}

func commitOf(h *Header, fk []byte) []byte {
	prk := prkFK(fk)
	defer clear(prk)
	cf := h.coreFull()
	return expand32(prk, labelCommit, cf[:])
}

func argonKey(password []byte, s *Slot) []byte {
	return argon2.IDKey(password, s.Salt[:], s.Argon.Passes, s.Argon.MemoryKiB, s.Argon.Lanes, 32)
}

// slotKS derives A1's slot key KS from the factor outputs:
//
//	PERSONAL KS = Argon2id(pw, salt)
//	QUANTUM  KS = e = HPKE Export("EGVAULT slot key v2", 32)
//	FORTRESS KS = HKDF-Extract(salt = e, IKM = Argon2id(pw, salt))
//
// FORTRESS is one slot type needing both factors (A6, F0); there is no route
// accepting either factor alone.
func slotKS(t Mode, pwKey, e []byte) []byte {
	switch t {
	case Personal:
		return append([]byte(nil), pwKey...)
	case Quantum:
		return append([]byte(nil), e...)
	case Fortress:
		return extract(e, pwKey)
	}
	return nil
}

// wrapKeys derives A1's UtC/HtE pair: Kenc = Expand(KS, "enc|" ‖ slotCtx),
// Tcom = Expand(KS, "com|" ‖ slotCtx).
func wrapKeys(ks []byte, ctx [32]byte) (kenc, tcom []byte) {
	return expand32(ks, labelEnc, ctx[:]), expand32(ks, labelCom, ctx[:])
}

var zeroNonce [12]byte // Kenc is single-use (fresh KS context per seal)

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

var (
	sharedOnce    sync.Once
	sharedLimiter *Limiter
)

// SharedLimiter is the process-wide limiter for BOTH creation and opening
// (2 operations, 512 MiB reserved peak). A process uses this one instance; a
// private Limiter is only for isolated tests.
func SharedLimiter() *Limiter {
	sharedOnce.Do(func() { sharedLimiter, _ = NewLimiter(2, 512<<10) })
	return sharedLimiter
}

// CreateParams are the public Core fields chosen by the creator.
type CreateParams struct {
	Mode             Mode
	Revision         uint32 // >= 1
	PreviousManifest [ManifestDigestBytes]byte
	ChunkCount       uint32 // AEGIS records: ceil(plaintext / ChunkBytes); NX2: planned chunk count N
	Argon            ArgonProfile
	Profile          ContentProfile // zero value = format 4 (AEGIS-LAB-01)
}

// Sealer holds a fresh FK between slot creation and Finish (L1-L2: FK is
// drawn inside the seal routine; no API accepts a caller FK).
type Sealer struct {
	mu    sync.Mutex
	h     *Header
	fk    []byte
	sched *Schedule
}

// NewSealer: count admission before any per-slot allocation; public admission
// of the requested Core; reservation on the SHARED limiter; a fresh FK and
// archive ID; then every slot's A1 committing wrap.
func NewSealer(lim *Limiter, p CreateParams, slots []Factors, policy Policy) (*Sealer, error) {
	if len(slots) < MinSlots || len(slots) > MaxSlots || len(slots) > policy.MaxSlots {
		return nil, errCreate
	}
	needPW, needQ := p.Mode == Personal || p.Mode == Fortress, p.Mode == Quantum || p.Mode == Fortress
	h := &Header{Mode: p.Mode, Revision: p.Revision, PreviousManifest: p.PreviousManifest,
		ChunkBytes: ChunkBytesFor(p.Profile), ChunkCount: p.ChunkCount, Slots: make([]Slot, len(slots)), Profile: p.Profile}
	if needPW {
		h.PasswordPolicy = PasswordPolicyID
	}
	rand.Read(h.ArchiveID[:])
	kem, kdf, aead := suite()
	for i := range slots {
		f := &slots[i]
		if (len(f.Password) != 0) != needPW || (f.Recipient != nil) != needQ || f.Private != nil || len(f.Password) > PasswordMaxBytes {
			return nil, errCreate
		}
		if needPW && !isPreparedPassword(f.Password) {
			return nil, errCreate
		}
		if needQ && f.Recipient.KEM().ID() != kem.ID() {
			return nil, errCreate
		}
		s := &h.Slots[i]
		s.Type = p.Mode
		if needPW {
			s.Argon = p.Argon
			rand.Read(s.Salt[:])
		}
		if needQ {
			s.RecipFP = sha256.Sum256(f.Recipient.Bytes())
			s.Enc = make([]byte, XWingEncBytes) // sized for admission; replaced below
		}
	}
	cost, err := Admit(h, policy)
	if err != nil {
		return nil, errCreate
	}
	release, err := lim.reserve(cost)
	if err != nil {
		return nil, ErrAdmission
	}
	defer release()

	fk := make([]byte, FileKeyBytes)
	rand.Read(fk)
	for i := range slots {
		s := &h.Slots[i]
		var pwKey, e []byte
		if needQ {
			enc, snd, err := hpke.NewSender(slots[i].Recipient, kdf, aead, sliceOf(h.slotInfo(i)))
			if err != nil || len(enc) != XWingEncBytes {
				clear(fk)
				return nil, errCreate
			}
			s.Enc = enc
			if e, err = snd.Export(exportContext, 32); err != nil || len(e) != 32 {
				clear(fk)
				return nil, errCreate
			}
		}
		if needPW {
			pwKey = argonKey(slots[i].Password, s)
		}
		ks := slotKS(s.Type, pwKey, e)
		ctx := h.slotCtx(i)
		kenc, tcom := wrapKeys(ks, ctx)
		copy(s.Tcom[:], tcom)
		copy(s.Wrapped[:], gcm(kenc).Seal(nil, zeroNonce[:], fk, ctx[:]))
		clear(pwKey)
		clear(e)
		clear(ks)
		clear(kenc)
	}
	sched, err := newSchedule(fk, h, PurposeSeal)
	if err != nil {
		clear(fk)
		return nil, errCreate
	}
	return &Sealer{h: h, fk: fk, sched: sched}, nil
}

func sliceOf(a [32]byte) []byte { return a[:] }

// Schedule returns the sealing schedule (capsule keys issued once).
func (s *Sealer) Schedule() *Schedule { return s.sched }

// Finish computes Commit over CoreFull, closes the schedule and destroys FK.
// It succeeds once only.
func (s *Sealer) Finish() (*Header, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fk == nil {
		return nil, errCreate
	}
	defer s.destroy()
	copy(s.h.Commitment[:], commitOf(s.h, s.fk))
	return s.h, nil
}

// Abort destroys FK and the schedule without producing a Core.
func (s *Sealer) Abort() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.destroy()
}

func (s *Sealer) destroy() {
	s.sched.Close()
	clear(s.fk)
	s.fk = nil
}

// testHookAEADOpen counts slot unwrap attempts (tests only).
var testHookAEADOpen func()

// OpenLab: class-P admission; reservation on the SHARED limiter; every slot
// processed (no early exit); an opening Schedule only if some slot's Tcom
// matched (constant-time) BEFORE its unwrap, the unwrap succeeded and Commit
// over CoreFull matched. The raw FK is never returned.
func OpenLab(lim *Limiter, h *Header, f Factors, policy Policy) (*Schedule, error) {
	fk, err := openFileKey(lim, h, f, policy)
	if err != nil {
		return nil, err
	}
	defer clear(fk)
	s, err := newSchedule(fk, h, PurposeOpen)
	if err != nil {
		return nil, ErrCredential
	}
	return s, nil
}

// finishSlot is the credential-dependent tail of one slot after its factor
// outputs exist (KS, Kenc, Tcom, the Tcom check, then only on a match the
// unwrap and the Commit check). Shared by OpenLab and the AC-7 harness.
// quantumOK=false (explicit decapsulation failure) is never eligible.
func finishSlot(h *Header, i int, pwKey, e []byte, quantumOK bool, found []byte) []byte {
	s := &h.Slots[i]
	ks := slotKS(s.Type, pwKey, e)
	ctx := h.slotCtx(i)
	kenc, tcom := wrapKeys(ks, ctx)
	defer clear(ks)
	defer clear(kenc)
	if subtle.ConstantTimeCompare(tcom, s.Tcom[:]) == 1 && quantumOK && found == nil {
		if testHookAEADOpen != nil {
			testHookAEADOpen()
		}
		if cand, err := gcm(kenc).Open(nil, zeroNonce[:], s.Wrapped[:], ctx[:]); err == nil && len(cand) == FileKeyBytes {
			if subtle.ConstantTimeCompare(commitOf(h, cand), h.Commitment[:]) == 1 {
				return cand
			}
			clear(cand)
		} else if equaliseClassC {
			equaliseDummyCommit(h)
		}
	} else if equaliseClassC {
		equaliseDummyUnwrap(kenc, s, ctx)
		equaliseDummyCommit(h)
	}
	return found
}

// equaliseClassC selects ABSOLUTE III 06 §3 option (ii), extended to Commit,
// as a LABORATORY switch for AC-7 measurement only. Default false: option (i),
// the A1 baseline (Tcom on every slot, AEAD only on a match). When true, every
// class-C path also performs a dummy AEAD open and a dummy Commit computation
// whose outputs are discarded unread, so no FK candidate from a failed Tcom is
// ever produced into a usable buffer (06 §3 item 1 is preserved). Choosing an
// option is the reviewer's decision (Q6, PO-5); not exposed outside tests.
var equaliseClassC = false

var equaliseSink byte

func equaliseDummyUnwrap(kenc []byte, s *Slot, ctx [32]byte) {
	if out, err := gcm(kenc).Open(nil, zeroNonce[:], s.Wrapped[:], ctx[:]); err == nil {
		clear(out) // unreachable for a Tcom mismatch except by GCM forgery; discarded unread
	}
}

func equaliseDummyCommit(h *Header) {
	var zero [FileKeyBytes]byte
	c := commitOf(h, zero[:]) // public constant key: reveals nothing, result discarded
	equaliseSink ^= c[0] & 0
}

// skipEncapsulationCheck lets one regression test exercise the runtime
// fail-closed path behind the public check. Tests only.
var skipEncapsulationCheck = false

func openFileKey(lim *Limiter, h *Header, f Factors, policy Policy) ([]byte, error) {
	cost, err := Admit(h, policy)
	if err != nil {
		return nil, ErrAdmission
	}
	if !skipEncapsulationCheck && CheckEncapsulations(h) != nil {
		return nil, ErrAdmission // class P: small-order X25519 point in a public encapsulation
	}
	needPW, needQ := h.Mode == Personal || h.Mode == Fortress, h.Mode == Quantum || h.Mode == Fortress
	if (len(f.Password) != 0) != needPW || (f.Private != nil) != needQ || f.Recipient != nil ||
		len(f.Password) > PasswordMaxBytes {
		return nil, ErrAdmission // the caller's own inputs do not fit the declared mode
	}
	if needPW && !isPreparedPassword(f.Password) {
		return nil, ErrAdmission
	}
	kem, kdf, aead := suite()
	if needQ && f.Private.KEM().ID() != kem.ID() {
		return nil, ErrAdmission
	}
	release, err := lim.reserve(cost)
	if err != nil {
		return nil, ErrAdmission
	}
	defer release()

	var found []byte
	for i := range h.Slots {
		s := &h.Slots[i]
		var pwKey, e []byte
		if needPW {
			pwKey = argonKey(f.Password, s)
		}
		quantumOK := !needQ
		if needQ {
			// FAIL-CLOSED (TRINITY II review): an explicit decapsulation or
			// export failure yields dummy work only, never eligible for
			// unwrap, even if a hostile header matches the dummy Tcom.
			if r, err := hpke.NewRecipient(s.Enc, f.Private, kdf, aead, sliceOf(h.slotInfo(i))); err == nil {
				var exportErr error
				e, exportErr = r.Export(exportContext, 32)
				quantumOK = exportErr == nil && len(e) == 32
			}
			if !quantumOK {
				clear(e)
				e = make([]byte, 32)
			}
		}
		found = finishSlot(h, i, pwKey, e, quantumOK, found)
		clear(pwKey)
		clear(e)
	}
	if found == nil {
		return nil, ErrCredential
	}
	return found, nil
}
