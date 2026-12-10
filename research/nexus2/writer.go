//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// Signer is the pinned ML-DSA-65 sender (as in EGVARC01).
type Signer struct{ sk *mldsa.PrivateKey }

// NewSigner derives a laboratory signer from a 32-byte public test seed.
func NewSigner(seed []byte) (*Signer, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	return &Signer{sk}, nil
}

// Public returns the encoded sender public key (the pin).
func (s *Signer) Public() []byte { return s.sk.PublicKey().Bytes() }

// Statement is the exact signed message (specification §4.4).
func Statement(core []byte, n uint32, streamDigest [32]byte) []byte {
	b := make([]byte, 0, len(statementLabel)+4+len(core)+4+32)
	b = append(b, statementLabel...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(core)))
	b = append(b, core...)
	b = binary.BigEndian.AppendUint32(b, n)
	return append(b, streamDigest[:]...)
}

// SealParams are the A1 credential inputs. Every A1 rule applies unchanged.
type SealParams struct {
	Limiter          *credential.Limiter
	Mode             credential.Mode
	Factors          []credential.Factors
	Policy           credential.Policy
	Argon            credential.ArgonProfile
	Revision         uint32
	PreviousManifest [credential.ManifestDigestBytes]byte
}

// Result describes a written archive.
type Result struct {
	Header       *credential.Header
	HH           [32]byte
	StreamDigest [32]byte
	Bytes        uint64
	// Publication fields are set only by CreateFile, never by Write.
	Published bool
	Durable   bool
	Residue   string
}

// Reject a writer that returns a short count without an error, rather than
// signing a digest of bytes that never reached the destination.
func writeExact(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

// emitter turns a plaintext byte stream into sealed chunks.
type emitter struct {
	ctx    context.Context
	w      io.Writer
	cc     *chunkCipher
	buf    []byte // ChunkBytes plaintext
	fill   int
	next   uint64
	out    []byte
	digest hash.Hash
	err    error
}

func (e *emitter) flush() {
	if e.err != nil {
		return
	}
	if e.ctx.Err() != nil {
		e.err = ErrCancelled
		return
	}
	ct, err := e.cc.seal(e.out[:0], e.next, e.buf)
	if err != nil {
		e.err = err
		return
	}
	if err := writeExact(e.w, ct); err != nil {
		e.err = err
		return
	}
	e.digest.Write(ct)
	e.next++
	e.fill = 0
	clear(e.buf)
}

func (e *emitter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 && e.err == nil {
		k := copy(e.buf[e.fill:], p)
		e.fill += k
		p = p[k:]
		if e.fill == ChunkBytes {
			e.flush()
		}
	}
	if e.err != nil {
		return 0, e.err
	}
	return total, nil
}

// padTo zero-fills the current chunk and appends whole zero chunks until
// exactly chunks chunks have been emitted. Bytes past fill are always zero
// because buf is cleared after every flush.
func (e *emitter) padTo(chunks uint64) {
	for e.err == nil && e.next < chunks {
		e.fill = ChunkBytes
		e.flush()
	}
	if e.err == nil && (e.next != chunks || e.fill != 0) {
		e.err = ErrSource
	}
}

// Write runs pass 2 (specification §6.3): A1 seal with ChunkCount = N, keys
// before Finish, HH after Finish, then header, chunks and signature trailer.
// The caller owns the destination and must discard it on any error.
func Write(ctx context.Context, w io.Writer, plan *Plan, sp SealParams, signer *Signer) (res Result, err error) {
	if ctx == nil || w == nil || plan == nil || signer == nil || signer.sk == nil || sp.Limiter == nil {
		return res, ErrSource
	}
	if ctx.Err() != nil {
		return res, ErrCancelled
	}
	plan, valid := plan.snapshotForWrite()
	if !valid {
		return res, ErrSource
	}
	if err := checkSource(ctx, plan.src); err != nil {
		return res, err
	}
	sealer, err := credential.NewSealer(sp.Limiter, credential.CreateParams{Mode: sp.Mode, Revision: sp.Revision,
		PreviousManifest: sp.PreviousManifest, ChunkCount: plan.N, Argon: sp.Argon, Profile: credential.ProfileNX2Lab},
		sp.Factors, sp.Policy)
	if err != nil {
		return res, err
	}
	chunkKey, metaKey, err := sealer.Schedule().CapsuleKeys()
	if err != nil {
		sealer.Abort()
		return res, err
	}
	keys := Keys{Meta: metaKey, Data: chunkKey}
	defer keys.Clear()
	h, err := sealer.Finish()
	if err != nil {
		return res, err
	}
	core := h.Encode()
	hh := h.HeaderHash()
	head := append([]byte(Magic), binary.BigEndian.AppendUint32(nil, uint32(len(core)))...)
	if err := writeExact(w, append(head, core...)); err != nil {
		return res, err
	}
	e := &emitter{ctx: ctx, w: w, cc: newChunkCipher(keys, hh, plan.N), buf: make([]byte, ChunkBytes),
		out: make([]byte, 0, ChunkWire), digest: sha256.New()}
	e.cc.m = plan.Cat.M
	e.digest.Write([]byte(streamLabel))
	// Metadata section: catalogue, zero fill to M chunks.
	e.Write(plan.catalogue)
	e.padTo(uint64(plan.Cat.M))
	if e.err != nil {
		return res, e.err
	}
	// Data section: every file's canonical blocks in catalogue order.
	block := make([]byte, BlockLogical)
	defer clear(block)
	var data uint64
	for i := range plan.Cat.Entries {
		ent := &plan.Cat.Entries[i]
		if ent.Kind != KindFile || e.err != nil {
			continue
		}
		rc, oerr := plan.src.Open(ent.Path)
		if oerr != nil {
			return res, ErrSource
		}
		var encoded uint64
		sum, ferr := fileBlocks(ctx, rc, ent.Size, plan.opt, block, func(codec byte, logical, body []byte) error {
			var hb [BlockHeader]byte
			hb[0] = codec
			binary.BigEndian.PutUint32(hb[1:], uint32(len(logical)))
			binary.BigEndian.PutUint32(hb[5:], uint32(len(body)))
			encoded += BlockHeader + uint64(len(body))
			if encoded > ent.Encoded {
				return ErrSource // differs from the plan: stop before writing more
			}
			e.Write(hb[:])
			e.Write(body)
			return e.err
		})
		if ce := rc.Close(); ferr == nil && ce != nil {
			ferr = ErrSource
		}
		if ferr != nil {
			return res, ferr
		}
		if sum != ent.Digest || encoded != ent.Encoded {
			return res, ErrSource // source changed between passes, or a non-deterministic codec
		}
		data += encoded
	}
	if data != plan.Cat.Data {
		return res, ErrSource
	}
	e.padTo(uint64(plan.N))
	if e.err != nil {
		return res, e.err
	}
	if err := checkSource(ctx, plan.src); err != nil {
		return res, err
	}
	if ctx.Err() != nil {
		return res, ErrCancelled
	}
	var sd [32]byte
	e.digest.Sum(sd[:0])
	sig, err := signer.sk.SignDeterministic(Statement(core, plan.N, sd), &mldsa.Options{Context: SignContext})
	if err != nil || len(sig) != SignatureBytes {
		return res, ErrSource
	}
	pub := signer.Public()
	if err := writeExact(w, append(bytes.Clone(pub), sig...)); err != nil {
		return res, err
	}
	if ctx.Err() != nil {
		return res, ErrCancelled
	}
	return Result{Header: h, HH: hh, StreamDigest: sd, Bytes: plan.Bytes(len(core))}, nil
}
