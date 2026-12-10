//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"reflect"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// Inspection is the result of the public pass. It is public information only.
type Inspection struct {
	Header       *credential.Header
	Core         []byte
	HH           [32]byte
	N            uint32
	StreamDigest [32]byte
	Trailer      []byte // sender public key ‖ signature
	Size         uint64
	verified     *inspectionState
}

// inspectionState owns the public-pass result independently of the exported
// view. Only Inspect can establish this state. Callers must not concurrently
// mutate an Inspection while entering OpenKeys or Extract.
type inspectionState struct {
	core, trailer []byte
	hh, digest    [32]byte
	n             uint32
	size          uint64
}

// snapshot rejects fabricated or edited views before credential work or staging,
// then returns an isolated copy for use across caller callbacks.
func (i *Inspection) snapshot() (*Inspection, bool) {
	if i == nil || i.verified == nil {
		return nil, false
	}
	v := i.verified
	if i.HH != v.hh || i.StreamDigest != v.digest || i.N != v.n || i.Size != v.size ||
		!bytes.Equal(i.Core, v.core) || !bytes.Equal(i.Trailer, v.trailer) {
		return nil, false
	}
	h, err := credential.DecodeProfile(v.core, credential.ProfileNX2Lab)
	if err != nil || !reflect.DeepEqual(i.Header, h) {
		return nil, false
	}
	return &Inspection{Header: h, Core: bytes.Clone(v.core), HH: v.hh, N: v.n,
		StreamDigest: v.digest, Trailer: bytes.Clone(v.trailer), Size: v.size}, true
}

// ExpectedSize is the exact archive length for a Core of coreLen bytes and N chunks.
func ExpectedSize(coreLen int, n uint32) uint64 {
	return uint64(8+4+coreLen) + uint64(n)*ChunkWire + TrailerBytes
}

// readHead reads magic, core length and Core; it checks only structure.
func readHead(r io.Reader) ([]byte, *credential.Header, error) {
	var pre [12]byte
	if _, err := io.ReadFull(r, pre[:]); err != nil || string(pre[:8]) != Magic {
		return nil, nil, ErrPublic
	}
	n := binary.BigEndian.Uint32(pre[8:])
	if n < credential.PrefixBytes+credential.CommitmentBytes || n > credential.MaxHeaderBytes {
		return nil, nil, ErrPublic
	}
	core := make([]byte, n)
	if _, err := io.ReadFull(r, core); err != nil {
		return nil, nil, ErrPublic
	}
	h, err := credential.DecodeProfile(core, credential.ProfileNX2Lab)
	if err != nil || h.ChunkBytes != ChunkBytes || h.ChunkCount < credential.NX2MinChunkCount || h.ChunkCount > credential.NX2LabMaxChunkCount {
		return nil, nil, ErrPublic
	}
	return core, h, nil
}

// Inspect is the public pass (specification §10.1). It reads the whole archive
// once, requires its length to equal ExpectedSize exactly, and verifies the
// pinned ML-DSA-65 sender signature over the Core and the ciphertext stream.
// It performs no credential work. size is the caller's stable file size.
func Inspect(ctx context.Context, r io.Reader, size uint64, pinned []byte) (result *Inspection, err error) {
	if ctx == nil || r == nil || len(pinned) != SignerPublic {
		return nil, ErrPublic
	}
	// A cancellation during a read or signature verification must not become
	// a public rejection or a successful inspection.
	defer func() {
		if ctx.Err() != nil {
			result, err = nil, ErrCancelled
		}
	}()
	if ctx.Err() != nil {
		return nil, ErrCancelled
	}
	core, h, err := readHead(r)
	if err != nil {
		return nil, err
	}
	if ExpectedSize(len(core), h.ChunkCount) != size {
		return nil, ErrPublic
	}
	d := sha256.New()
	d.Write([]byte(streamLabel))
	buf := make([]byte, ChunkWire)
	for i := uint32(0); i < h.ChunkCount; i++ {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, ErrPublic
		}
		d.Write(buf)
	}
	trailer := make([]byte, TrailerBytes)
	if _, err := io.ReadFull(r, trailer); err != nil {
		return nil, ErrPublic
	}
	if n, err := io.ReadAtLeast(r, buf[:1], 1); n != 0 || err != io.EOF {
		return nil, ErrPublic
	}
	if !bytes.Equal(trailer[:SignerPublic], pinned) {
		return nil, ErrPublic // sender policy: exact pinned key
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), trailer[:SignerPublic])
	if err != nil {
		return nil, ErrPublic
	}
	var sd [32]byte
	d.Sum(sd[:0])
	if mldsa.Verify(pk, Statement(core, h.ChunkCount, sd), trailer[SignerPublic:], &mldsa.Options{Context: SignContext}) != nil {
		return nil, ErrPublic
	}
	hh := h.HeaderHash()
	v := &inspectionState{core: bytes.Clone(core), trailer: bytes.Clone(trailer), hh: hh, digest: sd, n: h.ChunkCount, size: size}
	return &Inspection{Header: h, Core: core, HH: hh, N: h.ChunkCount, StreamDigest: sd, Trailer: trailer, Size: size, verified: v}, nil
}

// OpenKeys runs the unchanged A1 opening path for an inspected archive:
// public admission, small-order check, then OpenLab on the shared limiter.
// Errors are credential.ErrAdmission (class P) or credential.ErrCredential (class C).
func OpenKeys(lim *credential.Limiter, ins *Inspection, f credential.Factors, p credential.Policy) (Keys, error) {
	ins, valid := ins.snapshot()
	if !valid {
		return Keys{}, credential.ErrAdmission
	}
	if _, err := credential.Admit(ins.Header, p); err != nil {
		return Keys{}, credential.ErrAdmission
	}
	if credential.CheckEncapsulations(ins.Header) != nil {
		return Keys{}, credential.ErrAdmission
	}
	s, err := credential.OpenLab(lim, ins.Header, f, p)
	if err != nil {
		return Keys{}, err
	}
	defer s.Close()
	chunk, meta, err := s.CapsuleKeys()
	if err != nil {
		return Keys{}, credential.ErrCredential
	}
	return Keys{Meta: meta, Data: chunk}, nil
}
