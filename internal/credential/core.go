//go:build go1.27

// Package credential is the LABORATORY implementation of ABSOLUTE III
// candidate A1 (CONDITIONAL GO, laboratory only): PERSONAL, QUANTUM and
// FORTRESS slots, the per-slot UtC/HtE committing wrap (Tcom), the
// archive-level Commit over CoreFull and the single FK-level key schedule.
// It follows the ABSOLUTE I reference model (02 §2; code/absolute_lab/slot.go)
// with the ABSOLUTE III amendments AM-1..AM-10, the TRINITY II fail-closed
// corrections, and a byte-exact canonical header (AM-2).
//
// Synthetic-data research code only. Not an operational credential route.
// RELIC VIII A1-A9, AC-1..AC-17, AM-1..AM-10 and PO-1..PO-7 remain OPEN.
// No constant-time, side-channel or erasure claim.
package credential

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Mode is the declared protection policy. Policy F0: every slot has type =
// mode (no MIXED-OR policy is supported).
type Mode byte

const (
	Personal Mode = 1
	Quantum  Mode = 2
	Fortress Mode = 3
)

func (m Mode) name() string {
	switch m {
	case Personal:
		return "PERSONAL"
	case Quantum:
		return "QUANTUM"
	case Fortress:
		return "FORTRESS"
	}
	return ""
}

// A1 suite string (ABSOLUTE I reference model), bound into every context.
const SuiteString = "EGVAULT-v2|XWing|HKDF-SHA256|AES-256-GCM"

// Wire constants. TestLimitsMatchSharedTable checks each against
// limits-lab-04.json, which the Python implementation reads directly.
const (
	FormatVersion       = 4
	Suite               = 1 // registry: 1 = SuiteString; no other value, no fallback
	PrefixBytes         = 73
	CommitmentBytes     = 32
	MinSlots            = 1
	MaxSlots            = 8
	ArchiveIDBytes      = 16
	ManifestDigestBytes = 32
	ArgonSaltBytes      = 16
	ArgonPasses         = 3
	ArgonLanes          = 4
	XWingSeedBytes      = 32
	XWingPublicBytes    = 1216
	XWingEncBytes       = 1120
	RecipientFPBytes    = 32
	FileKeyBytes        = 32
	TcomBytes           = 32
	WrappedBytes        = FileKeyBytes + 16 // AES-256-GCM, nonce 0^96 (single-use Kenc)
	argonParamBytes     = 4 + 4 + 1 + ArgonSaltBytes
	ChunkBytes          = 1 << 20 // AEGIS-LAB-01 record size
	MaxChunkCount       = 128     // AEGIS-LAB-01 laboratory record limit (L7 bound is < 2^32)
	MaxHeaderBytes      = PrefixBytes + MaxSlots*1258 + CommitmentBytes
)

var magic = []byte("EGV-CORE")

// ContentProfile selects the content layer that a Core describes. It changes
// only the format byte and the admitted chunk parameters; every A1 derivation
// (slotInfo, slotCtx, wrap, Tcom, CoreFull, Commit, PRK_FK, contentCtx,
// K_chunk, K_meta, HH) is byte-for-byte the same formula for every profile.
//
// ProfileAegisLab01 is format 4 (the zero value; existing callers unchanged).
// ProfileNX2Lab is the NEXUS II / MONOLITH streaming-content LABORATORY profile.
// Its format byte 0xE5 is an experimental placeholder, NOT an allocated
// version: the final value is assigned only after independent review.
type ContentProfile byte

const (
	ProfileAegisLab01 ContentProfile = 0
	ProfileNX2Lab     ContentProfile = 1
)

// NX2 laboratory profile constants (specification/NEXUS-II-MONOLITH-CONTENT.md §4).
const (
	NX2LabFormatVersion = 0xE5
	NX2ChunkBytes       = 1 << 16  // plaintext bytes per chunk
	NX2MinChunkCount    = 2        // >= 1 metadata chunk and >= 1 data chunk
	NX2LabMaxChunkCount = 33 << 16 // 132 GiB record payload ceiling; allows 128 GiB logical input with framing and padding
)

func (p ContentProfile) format() (byte, bool) {
	switch p {
	case ProfileAegisLab01:
		return FormatVersion, true
	case ProfileNX2Lab:
		return NX2LabFormatVersion, true
	}
	return 0, false
}

// chunkRule reports whether (chunkBytes, chunkCount) is admitted by the profile.
func (p ContentProfile) chunkRule(chunkBytes, chunkCount uint32) bool {
	switch p {
	case ProfileAegisLab01:
		return chunkBytes == ChunkBytes && chunkCount <= MaxChunkCount
	case ProfileNX2Lab:
		return chunkBytes == NX2ChunkBytes && chunkCount >= NX2MinChunkCount && chunkCount <= NX2LabMaxChunkCount
	}
	return false
}

// ChunkBytesFor returns the fixed chunk size of a profile (0 if unknown).
func ChunkBytesFor(p ContentProfile) uint32 {
	switch p {
	case ProfileAegisLab01:
		return ChunkBytes
	case ProfileNX2Lab:
		return NX2ChunkBytes
	}
	return 0
}

// SlotBytes returns the exact encoded size of one slot of the given mode.
func SlotBytes(m Mode) int {
	switch m {
	case Personal:
		return 1 + argonParamBytes + TcomBytes + WrappedBytes // 106
	case Quantum:
		return 1 + RecipientFPBytes + XWingEncBytes + TcomBytes + WrappedBytes // 1233
	case Fortress:
		return 1 + argonParamBytes + RecipientFPBytes + XWingEncBytes + TcomBytes + WrappedBytes // 1258
	}
	return 0
}

// EncodedLen is the exact canonical length: 73 + n*SlotBytes(mode) + 32.
func EncodedLen(m Mode, n int) int { return PrefixBytes + n*SlotBytes(m) + CommitmentBytes }

// ArgonProfile is one admitted Argon2id parameter set.
type ArgonProfile struct {
	MemoryKiB uint32
	Passes    uint32
	Lanes     uint8
}

// Slot is one credential slot. All slots of a header have Type == header mode.
type Slot struct {
	Type    Mode
	Argon   ArgonProfile           // PERSONAL, FORTRESS
	Salt    [ArgonSaltBytes]byte   // PERSONAL, FORTRESS
	RecipFP [RecipientFPBytes]byte // QUANTUM, FORTRESS: SHA-256(recipient public key)
	Enc     []byte                 // QUANTUM, FORTRESS: X-Wing encapsulation, XWingEncBytes
	Tcom    [TcomBytes]byte
	Wrapped [WrappedBytes]byte
}

// Header is the canonical Core plus Commit.
type Header struct {
	Mode             Mode
	PasswordPolicy   byte // PasswordPolicyID for PERSONAL/FORTRESS, 0 for QUANTUM
	ArchiveID        [ArchiveIDBytes]byte
	Revision         uint32                    // >= 1; increments on every seal (L4)
	PreviousManifest [ManifestDigestBytes]byte // all zero iff Revision == 1
	ChunkBytes       uint32
	ChunkCount       uint32
	Slots            []Slot
	Commitment       [CommitmentBytes]byte
	Profile          ContentProfile // not a separate wire field: selects the format byte
}

var errDecode = errors.New("credential core malformed")

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func (h *Header) encodePrefix() []byte {
	version, _ := h.Profile.format() // an unknown profile encodes 0, which no decoder accepts
	b := append(bytes.Clone(magic), version, Suite, byte(h.Mode), h.PasswordPolicy)
	b = append(b, h.ArchiveID[:]...)
	b = binary.BigEndian.AppendUint32(b, h.Revision)
	b = append(b, h.PreviousManifest[:]...)
	b = binary.BigEndian.AppendUint32(b, h.ChunkBytes)
	b = binary.BigEndian.AppendUint32(b, h.ChunkCount)
	return append(b, byte(len(h.Slots)))
}

// ---- A1 contexts (ABSOLUTE I reference model, byte-for-byte) ------------------

// contentCtx = SHA-256("EGVAULT content v2|" ‖ suite ‖ "|" ‖ archiveID ‖ u32 chunkSize ‖ u32 chunkCount)
func (h *Header) contentCtx() [32]byte {
	d := sha256.New()
	d.Write([]byte("EGVAULT content v2|" + SuiteString + "|"))
	d.Write(h.ArchiveID[:])
	d.Write(u32(h.ChunkBytes))
	d.Write(u32(h.ChunkCount))
	var out [32]byte
	d.Sum(out[:0])
	return out
}

// slotInfo is known before HPKE setup (it excludes enc). It binds the suite,
// archive ID, policy, slot type and index, salt, Argon2id parameters and the
// recipient fingerprint. For a QUANTUM slot the salt is empty and the Argon2id
// fields are zero; for PERSONAL the fingerprint is empty.
func (h *Header) slotInfo(i int) [32]byte {
	s := &h.Slots[i]
	d := sha256.New()
	d.Write([]byte("EGVAULT slot info v2|" + SuiteString + "|" + h.Mode.name() + "|" + s.Type.name() + "|"))
	d.Write(h.ArchiveID[:])
	d.Write(u32(uint32(i)))
	if s.Type == Personal || s.Type == Fortress {
		d.Write(s.Salt[:])
		d.Write(u32(s.Argon.Passes))
		d.Write(u32(s.Argon.MemoryKiB))
		d.Write([]byte{s.Argon.Lanes})
	} else {
		d.Write(u32(0))
		d.Write(u32(0))
		d.Write([]byte{0})
	}
	if s.Type == Quantum || s.Type == Fortress {
		d.Write(s.RecipFP[:])
	}
	var out [32]byte
	d.Sum(out[:0])
	return out
}

// slotCtx = SHA-256("EGVAULT slot ctx v2|" ‖ slotInfo ‖ enc). It contains only
// archive invariants and this slot's own descriptor (CR-4): never other slots,
// Commit or the manifest.
func (h *Header) slotCtx(i int) [32]byte {
	info := h.slotInfo(i)
	d := sha256.New()
	d.Write([]byte("EGVAULT slot ctx v2|"))
	d.Write(info[:])
	d.Write(h.Slots[i].Enc)
	var out [32]byte
	d.Sum(out[:0])
	return out
}

func (s *Slot) encode() []byte {
	b := []byte{byte(s.Type)}
	if s.Type == Personal || s.Type == Fortress {
		b = binary.BigEndian.AppendUint32(b, s.Argon.MemoryKiB)
		b = binary.BigEndian.AppendUint32(b, s.Argon.Passes)
		b = append(b, s.Argon.Lanes)
		b = append(b, s.Salt[:]...)
	}
	if s.Type == Quantum || s.Type == Fortress {
		b = append(b, s.RecipFP[:]...)
		b = append(b, s.Enc...)
	}
	b = append(b, s.Tcom[:]...)
	return append(b, s.Wrapped[:]...)
}

// encodeCore is every canonical byte except Commit.
func (h *Header) encodeCore() []byte {
	b := h.encodePrefix()
	for i := range h.Slots {
		b = append(b, h.Slots[i].encode()...)
	}
	return b
}

// coreFull is the CoreFull digest committed by Commit (CR-2). It covers every
// canonical header byte except Commit: suite, mode, password policy, archive
// identity, revision, previous manifest, chunk parameters and every slot
// (K3). It excludes Commit, the manifest and chunk hashes (CR-2, CD-1/CD-3).
func (h *Header) coreFull() [32]byte {
	return sha256.Sum256(append([]byte("EGVAULT core v2 canonical|"), h.encodeCore()...))
}

// HeaderHash HH = SHA-256 of the complete canonical header including Commit.
// The sender signature covers it (CR-6).
func (h *Header) HeaderHash() [32]byte { return sha256.Sum256(h.Encode()) }

// Encode returns the canonical encoding.
func (h *Header) Encode() []byte { return append(h.encodeCore(), h.Commitment[:]...) }

// Decode parses exactly one canonical Core (structure and lengths only). It
// allocates at most len(b) <= MaxHeaderBytes; the slot count is checked before
// the slot slice is allocated. Parameter, mode and work admission happen in
// Admit before any credential operation.
func Decode(b []byte) (*Header, error) { return DecodeProfile(b, ProfileAegisLab01) }

// DecodeProfile parses exactly one canonical Core of the given profile only.
// There is no version negotiation: a format-4 decoder never accepts 0xE5 and
// an NX2 decoder never accepts format 4 (no downgrade or cross-profile reuse).
func DecodeProfile(b []byte, p ContentProfile) (*Header, error) {
	version, ok := p.format()
	if !ok || len(b) < PrefixBytes+CommitmentBytes || len(b) > MaxHeaderBytes ||
		!bytes.Equal(b[:8], magic) || b[8] != version || b[9] != Suite {
		return nil, errDecode
	}
	h := &Header{Mode: Mode(b[10]), PasswordPolicy: b[11], Profile: p}
	n := int(b[72])
	size := SlotBytes(h.Mode)
	if size == 0 || n < MinSlots || n > MaxSlots || len(b) != EncodedLen(h.Mode, n) {
		return nil, errDecode
	}
	copy(h.ArchiveID[:], b[12:28])
	h.Revision = binary.BigEndian.Uint32(b[28:32])
	copy(h.PreviousManifest[:], b[32:64])
	h.ChunkBytes = binary.BigEndian.Uint32(b[64:68])
	h.ChunkCount = binary.BigEndian.Uint32(b[68:72])
	h.Slots = make([]Slot, n)
	off := PrefixBytes
	for i := range h.Slots {
		s := &h.Slots[i]
		s.Type = Mode(b[off])
		off++
		if s.Type != h.Mode {
			return nil, errDecode
		}
		if s.Type == Personal || s.Type == Fortress {
			s.Argon.MemoryKiB = binary.BigEndian.Uint32(b[off:])
			s.Argon.Passes = binary.BigEndian.Uint32(b[off+4:])
			s.Argon.Lanes = b[off+8]
			copy(s.Salt[:], b[off+9:off+argonParamBytes])
			off += argonParamBytes
		}
		if s.Type == Quantum || s.Type == Fortress {
			copy(s.RecipFP[:], b[off:])
			off += RecipientFPBytes
			s.Enc = bytes.Clone(b[off : off+XWingEncBytes])
			off += XWingEncBytes
		}
		copy(s.Tcom[:], b[off:])
		off += TcomBytes
		copy(s.Wrapped[:], b[off:])
		off += WrappedBytes
	}
	copy(h.Commitment[:], b[off:])
	return h, nil
}
