//go:build go1.27

// Package nexus2 is the NEXUS II / MONOLITH streaming authenticated content
// LABORATORY reference implementation (specification/NEXUS-II-MONOLITH-CONTENT.md).
//
// It is research code over synthetic data. It is not an operational credential
// route, no shipped command or desktop path imports it, and no format value is
// allocated: the container magic "EGVXNX02" and Core format byte 0xE5 are
// laboratory placeholders. ABSOLUTE III candidate A1 is used unchanged through
// internal/credential (profile ProfileNX2Lab selects only the format byte and
// chunk admission). No review gate is closed by this package.
//
// Layering:
//
//	plan.go      pass 1: snapshot, canonical blocks, sizes, digests, catalogue, N
//	writer.go    pass 2: A1 seal, HH, per-chunk AEAD, signature trailer
//	inspect.go   public pass: structure, exact length, sender signature (class P)
//	extract.go   credential open, decrypt pass, catalogue and block validation,
//	             private staging; publication only after every check
//	stage.go     confined staging (os.Root) and no-replace publication
package nexus2

import "errors"

// Wire constants (specification §4–§7). Changing any of them is a format change.
const (
	Magic           = "EGVXNX02" // laboratory placeholder, NOT allocated
	ChunkBytes      = 1 << 16   // plaintext per chunk (credential.NX2ChunkBytes)
	TagBytes        = 16
	ChunkWire       = ChunkBytes + TagBytes
	SegmentChunks   = 1 << 16 // chunks per derived AEAD key (4 GiB of plaintext)
	BlockLogical    = 1 << 20 // canonical logical block size
	BlockHeader     = 9       // u8 codec, u32 logical, u32 encoded
	MaxMetaChunks   = 256     // catalogue section <= 16 MiB
	MaxEntries      = 16384
	MaxPathBytes    = 1024
	MaxComponent    = 255
	MaxDepth        = 64
	SignerPublic    = 1952 // ML-DSA-65
	SignatureBytes  = 3309 // ML-DSA-65
	TrailerBytes    = SignerPublic + SignatureBytes
	SignContext     = "EVA-GALAXY VAULT NX2 LAB 01"
	statementLabel  = "EVA-GALAXY VAULT/nx2-statement/lab1\x00"
	streamLabel     = "EGV-NX2-LAB stream|"
	aadLabel        = "EGV-NX2-LAB chunk|"
	keyLabel        = "EGV-NX2-LAB key|"
	catalogueMagic  = "EGVNX2CT"
	catalogueFixed  = 8 + 4 + 4 + 4 + 8 + 8 + 4 // magic, 4 policy bytes, M, E, L, D, catalogue length
	CatalogueV1     = 1
	NamePolicyV1    = 1 // EGV-NAME-1
	PadNone         = 0
	PadPadme        = 1
	CompressNone    = 0
	CompressZstd    = 1
	CodecRaw        = 0
	CodecZstd       = 1
	RoleMeta   byte = 'M'
	RoleData   byte = 'D'
	KindDirectory   = 1
	KindFile        = 2
	ZstdWindowMax   = 1 << 20
)

// Error classes (specification §12.3). Callers must not branch on anything finer.
var (
	// ErrPublic: rejected from public bytes before any credential work.
	ErrPublic = errors.New("nx2: archive rejected before credential processing")
	// ErrContent: authenticated-content failure after the credential succeeded
	// (AEAD, grammar, digest, totals, padding, names). Nothing is published.
	ErrContent = errors.New("nx2: authenticated content invalid; nothing published")
	// ErrCancelled: cooperative cancellation. Never reported as tampering.
	ErrCancelled = errors.New("nx2: operation cancelled; nothing published")
	// ErrSource: the source changed between planning and sealing, or is unsupported.
	ErrSource = errors.New("nx2: source rejected or changed during sealing")
	// ErrStage: private staging or publication failed; see residue.
	ErrStage = errors.New("nx2: staging or publication failed")
	// ErrCodec: the archive requires a codec that this build does not provide.
	ErrCodec = errors.New("nx2: required codec unavailable")
)
