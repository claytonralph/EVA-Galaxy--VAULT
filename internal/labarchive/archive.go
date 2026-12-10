//go:build go1.27

// Package labarchive is the LABORATORY signed archive container that binds
// the credential Core (internal/credential, format 4) to one unchanged NEXUS
// VLC1 capsule and to a pinned ML-DSA-65 sender. It exists to qualify the
// credential subsystem end to end with synthetic fixtures. It is not an
// operational credential route: nothing in cmd/ or the desktop calls it, and
// no formal gate is closed by it.
//
// Layout (big-endian):
//
//	magic "EGVARC01"         8
//	core_len  u32            4    93..MaxHeaderBytes
//	core                     core_len   credential Core, format 4
//	capsule_len u64          8    1..MaxCapsuleBytes
//	capsule                  capsule_len  NEXUS VLC1, unchanged
//	sender public key        1952 ML-DSA-65
//	signature                3309 ML-DSA-65 over Statement, context ArchiveSignContext
//
// Bindings (ABSOLUTE III A1, CR-6): the ML-DSA-65 sender signature covers the
// complete header (so HH and Commit) and the capsule length and digest; the
// capsule's own VLC1 signer must equal the archive signer; the capsule keys
// derive from the Core's FK via PRK_FK and contentCtx, which binds the
// archive ID, chunk size and chunk count; the capsule's AEGIS record count
// must equal the Core's ChunkCount (public check). CoreFull excludes content
// hashes (CR-2).
package labarchive

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/seal"
)

const (
	Magic              = "EGVARC01"
	SignerPublicBytes  = 1952
	SignatureBytes     = 3309
	MaxCapsuleBytes    = 100 << 20 // inside nexus.MaxLabOutputBytes with Core and trailer
	ArchiveSignContext = "EVA-GALAXY VAULT ARCHIVE LAB 03"
	statementLabel     = "EVA-GALAXY VAULT/archive-statement/v1\x00"
	vlc1SignContext    = "EVA-GALAXY VAULT SEAL LAB 01" // existing NEXUS context, unchanged
	trailerBytes       = SignerPublicBytes + SignatureBytes
	MaxArchiveBytes    = 8 + 4 + credential.MaxHeaderBytes + 8 + MaxCapsuleBytes + trailerBytes
)

// ErrPublic: rejected on public data only (structure, sender, binding).
var ErrPublic = errors.New("archive rejected before credential processing")

// ErrCreate: creation refused or failed; nothing was published.
var ErrCreate = errors.New("archive creation failed")

// ErrRestore: credentials accepted but authenticated restoration failed.
var ErrRestore = errors.New("archive restoration failed")

// ErrCancelled: the caller cancelled; nothing was published. Reported
// separately so cancellation is never mistaken for a rejection.
var ErrCancelled = errors.New("archive operation cancelled")

func classify(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ErrCancelled
	}
	return err
}

// Statement is exactly what the sender signs.
func Statement(core []byte, capsuleLen uint64, capsuleDigest [32]byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte(statementLabel), uint32(len(core)))
	b = append(b, core...)
	b = binary.BigEndian.AppendUint64(b, capsuleLen)
	return append(b, capsuleDigest[:]...)
}

// Signer is a lab ML-DSA-65 sender identity.
type Signer struct{ sk *mldsa.PrivateKey }

func NewSigner(seed []byte) (*Signer, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, ErrCreate
	}
	return &Signer{sk: sk}, nil
}

func (s *Signer) Public() []byte { return s.sk.PublicKey().Bytes() }
func (s *Signer) Pin() [32]byte  { return sha256.Sum256(s.Public()) }
func (s *Signer) sign(msg []byte, context string) ([]byte, error) {
	return s.sk.SignDeterministic(msg, &mldsa.Options{Context: context})
}

// Inspection is the credential-free public result (AM-7). It says nothing
// about decryptability, key match or restorability.
type Inspection struct {
	Core          *credential.Header
	CoreBytes     []byte
	CapsuleOffset int64
	CapsuleLen    int64
	CapsuleDigest [32]byte
	Pin           [32]byte
}

// Inspect verifies structure, the pinned archive signature, the Core-to-
// capsule digest binding and the capsule's own pinned VLC1 signature, reading
// the stream once. It performs no credential operation.
func Inspect(ctx context.Context, r io.Reader, pin *[32]byte) (*Inspection, error) {
	if ctx == nil || r == nil || pin == nil {
		return nil, ErrPublic
	}
	var fixed [12]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil || string(fixed[:8]) != Magic {
		return nil, ErrPublic
	}
	coreLen := binary.BigEndian.Uint32(fixed[8:])
	if coreLen < credential.PrefixBytes || coreLen > credential.MaxHeaderBytes {
		return nil, ErrPublic // bounded before allocation
	}
	core := make([]byte, coreLen)
	if _, err := io.ReadFull(r, core); err != nil {
		return nil, ErrPublic
	}
	h, err := credential.Decode(core)
	if err != nil {
		return nil, ErrPublic
	}
	var lenBuf [8]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, ErrPublic
	}
	capLen := binary.BigEndian.Uint64(lenBuf[:])
	if capLen == 0 || capLen > MaxCapsuleBytes {
		return nil, ErrPublic
	}
	hasher := sha256.New()
	counter := &aegisCounter{}
	capsule := io.TeeReader(io.LimitReader(r, int64(capLen)), io.MultiWriter(hasher, counter))
	if _, err := seal.InspectLabCapsule(ctx, capsule, pin, int64(capLen)); err != nil {
		return nil, ErrPublic
	}
	if _, err := io.Copy(io.Discard, capsule); err != nil {
		return nil, ErrPublic
	}
	var digest [32]byte
	hasher.Sum(digest[:0])
	if n, ok := counter.result(); !ok || n != h.ChunkCount {
		return nil, ErrPublic // capsule record framing disagrees with the Core's ChunkCount
	}
	var trailer [trailerBytes]byte
	if _, err := io.ReadFull(r, trailer[:]); err != nil {
		return nil, ErrPublic
	}
	if n, end := r.Read(make([]byte, 1)); n != 0 || end != io.EOF {
		return nil, ErrPublic // trailing data
	}
	pub := trailer[:SignerPublicBytes]
	if sha256.Sum256(pub) != *pin {
		return nil, ErrPublic
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
	if err != nil {
		return nil, ErrPublic
	}
	if err := mldsa.Verify(pk, Statement(core, capLen, digest), trailer[SignerPublicBytes:], &mldsa.Options{Context: ArchiveSignContext}); err != nil {
		return nil, ErrPublic
	}
	return &Inspection{Core: h, CoreBytes: core, CapsuleOffset: int64(12 + coreLen + 8), CapsuleLen: int64(capLen), CapsuleDigest: digest, Pin: *pin}, nil
}

// aegisCounter parses the public VLC1 + AEGIS-LAB-01 framing while the
// capsule streams past: VLC1 prefix, the encrypted metadata length, the AEGIS
// header, then (kind u8, length u32) record frames. It counts kind-1 records.
type aegisCounter struct {
	buf     []byte
	stage   int // 0 VLC1 prefix, 1 skip envelope, 2 AEGIS header, 3 frames
	skip    int
	records uint32
	bad     bool
}

const vlc1PrefixBytes = 8 + 32 + 1952 + 3309

func (c *aegisCounter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && !c.bad {
		if c.skip > 0 {
			k := min(c.skip, len(p))
			c.skip -= k
			p = p[k:]
			continue
		}
		need := map[int]int{0: vlc1PrefixBytes, 2: 18, 3: 5}[c.stage]
		k := min(need-len(c.buf), len(p))
		c.buf = append(c.buf, p[:k]...)
		p = p[k:]
		if len(c.buf) < need {
			break
		}
		switch c.stage {
		case 0:
			if string(c.buf[:4]) != "VLC1" {
				c.bad = true
			}
			c.skip = int(binary.BigEndian.Uint32(c.buf[4:8]))
			c.stage = 2
		case 2:
			if string(c.buf) != "VAULT-AEGIS-LAB-01" {
				c.bad = true
			}
			c.stage = 3
		case 3:
			kind, size := c.buf[0], int(binary.BigEndian.Uint32(c.buf[1:5]))
			if kind == 1 {
				c.records++
			} else if kind != 2 {
				c.bad = true
			}
			c.skip = size
		}
		c.buf = c.buf[:0]
	}
	return n, nil
}

func (c *aegisCounter) result() (uint32, bool) {
	return c.records, !c.bad && c.stage == 3 && c.skip == 0 && len(c.buf) == 0
}

// CreateRequest describes one laboratory seal of a synthetic fixture folder.
type CreateRequest struct {
	Workspace   string // private absolute directory owned by the caller (scratch)
	Destination string // absolute path; must not exist (exclusive publication)
	SourceRoot  string
	Selected    []nexus.Entry
	Budget      nexus.RestoreBudget
	Params      credential.CreateParams // ChunkCount is computed from the plan
	Slots       []credential.Factors
	Policy      credential.Policy
	Signer      *Signer
}

// CreateResult separates publication from cleanup (accurate residue reporting).
type CreateResult struct {
	Published bool
	Bytes     int64
	Residue   []string // scratch paths that could not be removed
	Pin       [32]byte
}

// Create seals the fixture: credential slots (shared limiter), capsule keys
// from the sealing schedule, the unchanged NEXUS capsule writer, the content
// digest bound by the archive commitment, the sender signature, then exclusive
// verified publication through nexus.PublishLabVerifiedOutput, whose verifier
// is the complete public Inspect of the staged bytes.
func Create(ctx context.Context, lim *credential.Limiter, pool *resource.Admission, req CreateRequest) (res CreateResult, err error) {
	defer func() {
		if err != nil {
			err = classify(ctx, err)
		}
	}()
	if ctx == nil || req.Signer == nil || !filepath.IsAbs(req.Workspace) || !filepath.IsAbs(req.Destination) {
		return res, ErrCreate
	}
	plan, err := nexus.PlanLabSelection(ctx, req.SourceRoot, req.Selected, req.Budget)
	if err != nil {
		return res, ErrCreate
	}
	entries, err := plan.LabContentManifest(ctx)
	if err != nil {
		return res, ErrCreate
	}
	var total uint64
	for _, e := range entries {
		total += e.Bytes
	}
	req.Params.ChunkCount = uint32((total + credential.ChunkBytes - 1) / credential.ChunkBytes)
	sealer, err := credential.NewSealer(lim, req.Params, req.Slots, req.Policy)
	if err != nil {
		return res, err
	}
	finished := false
	defer func() {
		if !finished {
			sealer.Abort()
		}
	}()
	dataKey, metaKey, err := sealer.Schedule().CapsuleKeys()
	if err != nil {
		return res, ErrCreate
	}
	defer clear(dataKey)
	defer clear(metaKey)

	session, err := startScratch(req.Workspace)
	if session != nil {
		defer func() { res.Residue = append(res.Residue, session.cleanup()...) }()
	}
	if err != nil {
		return res, ErrCreate
	}
	scratch, err := session.create("scratch")
	if err != nil {
		return res, ErrCreate
	}
	capsuleFile, err := session.create("capsule")
	if err != nil {
		return res, ErrCreate
	}

	pr, pw := io.Pipe()
	defer pr.Close()
	go func() { pw.CloseWithError(plan.StreamLabPayload(ctx, entries, req.Budget, pw)) }()
	pin := req.Signer.Pin()
	sign := func(p []byte) ([]byte, error) { return req.Signer.sign(p, vlc1SignContext) }
	if _, err := seal.WriteLabCapsule(ctx, pr, scratch, capsuleFile, entries, req.Budget, dataKey, metaKey, req.Signer.Public(), sign); err != nil {
		pr.CloseWithError(err)
		return res, ErrCreate
	}
	if err := plan.Recheck(ctx); err != nil {
		return res, ErrCreate // source changed while sealing
	}
	capLen, err := capsuleFile.Seek(0, io.SeekEnd)
	if err != nil || capLen <= 0 || capLen > MaxCapsuleBytes {
		return res, ErrCreate
	}
	if _, err := capsuleFile.Seek(0, io.SeekStart); err != nil {
		return res, ErrCreate
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, capsuleFile); err != nil {
		return res, ErrCreate
	}
	var digest [32]byte
	hasher.Sum(digest[:0])
	h, err := sealer.Finish()
	finished = true
	if err != nil {
		return res, ErrCreate
	}
	core := h.Encode()
	sig, err := req.Signer.sign(Statement(core, uint64(capLen), digest), ArchiveSignContext)
	if err != nil {
		return res, ErrCreate
	}
	if _, err := capsuleFile.Seek(0, io.SeekStart); err != nil {
		return res, ErrCreate
	}
	head := binary.BigEndian.AppendUint32([]byte(Magic), uint32(len(core)))
	head = append(head, core...)
	head = binary.BigEndian.AppendUint64(head, uint64(capLen))
	stream := io.MultiReader(bytes.NewReader(head), io.LimitReader(capsuleFile, capLen), bytes.NewReader(append(req.Signer.Public(), sig...)))
	out, err := nexus.PublishLabVerifiedOutput(ctx, pool, req.Destination, stream, MaxArchiveBytes,
		func(c context.Context, r io.Reader) error { _, e := Inspect(c, r, &pin); return e })
	res.Published, res.Bytes, res.Pin = out.Published, out.Bytes, pin
	if out.Residue != "" {
		res.Residue = append(res.Residue, out.Residue)
	}
	if err != nil || !out.Published {
		return res, ErrCreate
	}
	return res, nil
}

// OpenRequest describes one laboratory restoration.
type OpenRequest struct {
	Archive string   // immutable snapshot exclusively owned by the caller
	Pin     [32]byte // trusted local sender pin (never from the archive)
	Factors credential.Factors
	Policy  credential.Policy
	Budget  nexus.RestoreBudget
	Parent  string // existing private directory
	Name    string // new name; publication is exclusive (no replacement)
}

// Open performs, in order: public inspection (no credential work), credential
// admission and opening on the shared limiter, then the unchanged NEXUS
// seekable restore, which authenticates the complete capsule before any
// plaintext staging and publishes the tree exclusively.
func Open(ctx context.Context, lim *credential.Limiter, req OpenRequest) (pub nexus.LabTreePublication, err error) {
	defer func() {
		if err != nil {
			err = classify(ctx, err)
		}
	}()
	var zero nexus.LabTreePublication
	if ctx == nil || ctx.Err() != nil {
		return zero, ErrPublic
	}
	f, err := os.Open(req.Archive)
	if err != nil {
		return zero, ErrPublic
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > MaxArchiveBytes {
		return zero, ErrPublic
	}
	ins, err := Inspect(ctx, f, &req.Pin)
	if err != nil {
		return zero, ErrPublic
	}
	sched, err := credential.OpenLab(lim, ins.Core, req.Factors, req.Policy)
	if err != nil {
		return zero, err // ErrAdmission or ErrCredential, unchanged
	}
	defer sched.Close()
	dataKey, metaKey, err := sched.CapsuleKeys()
	if err != nil {
		return zero, ErrRestore
	}
	defer clear(dataKey)
	defer clear(metaKey)
	section := io.NewSectionReader(f, ins.CapsuleOffset, ins.CapsuleLen)
	pub, err = seal.RestoreLabCapsuleSeekable(ctx, section, dataKey, metaKey, &req.Pin, req.Budget, req.Parent, req.Name)
	if err != nil {
		return pub, ErrRestore
	}
	return pub, nil
}
