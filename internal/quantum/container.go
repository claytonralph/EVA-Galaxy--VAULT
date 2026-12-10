package quantum

import (
	"context"
	"encoding/binary"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

// Laboratory framing only. Not a released archive format or a key commitment.
// QLC1 || header length (u16 BE) || capsule length (u64 BE) || capsule digest
// (32) || canonical header || ordered slots || signer key || signature || capsule.
const (
	labContainerFixed     = 4 + 2 + 8 + 32
	LabSignerBytes        = 1952
	LabSignatureBytes     = 3309
	MaxLabContainerPrefix = labContainerFixed + headerFixed + 32*labSlotLimit + labSlotLimit*LabEnvelopeBytes + LabSignerBytes + LabSignatureBytes
)

// LabContainerPrefix contains public, UNAUTHENTICATED metadata. Parsing does
// not confer trust, credential validity, or permission to restore.
type LabContainerPrefix struct {
	Header        []byte
	Envelopes     [][]byte
	CapsuleBytes  int64
	CapsuleDigest [32]byte
	PublicKey     []byte
	Signature     []byte
}

func labPrefixSize(headerBytes, slots int) int {
	return labContainerFixed + headerBytes + slots*LabEnvelopeBytes + LabSignerBytes + LabSignatureBytes
}

// EncodeLabContainerPrefix serialises only metadata. The caller must append
// the exact capsule and authenticate the complete container before use.
func EncodeLabContainerPrefix(p LabContainerPrefix, maxCapsule, maxTotal int64) ([]byte, error) {
	h, err := DecodeLabHeader(p.Header)
	if err != nil || len(p.Envelopes) != len(h.Recipients) || len(p.PublicKey) != LabSignerBytes || len(p.Signature) != LabSignatureBytes || p.CapsuleBytes <= 0 || p.CapsuleBytes > maxCapsule {
		return nil, errHeader
	}
	n := labPrefixSize(len(p.Header), len(p.Envelopes))
	if maxTotal < int64(n) || p.CapsuleBytes > maxTotal-int64(n) {
		return nil, errHeader
	}
	for _, slot := range p.Envelopes {
		if len(slot) != LabEnvelopeBytes {
			return nil, errHeader
		}
	}
	out := make([]byte, 0, n)
	out = append(out, "QLC1"...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(p.Header)))
	out = binary.BigEndian.AppendUint64(out, uint64(p.CapsuleBytes))
	out = append(out, p.CapsuleDigest[:]...)
	out = append(out, p.Header...)
	for _, slot := range p.Envelopes {
		out = append(out, slot...)
	}
	out = append(out, p.PublicKey...)
	out = append(out, p.Signature...)
	return out, nil
}

// ReadLabContainerPrefix checks length and budgets before bounded metadata
// allocation, then reads exactly the prefix. It never reads capsule bytes on
// success. The caller must authenticate the prefix and verify capsule and EOF.
// Caller supplies a trusted resource policy and deadlines for blocking reads.
func ReadLabContainerPrefix(ctx context.Context, source io.Reader, maxCapsule, maxTotal int64) (LabContainerPrefix, error) {
	var p LabContainerPrefix
	if ctx == nil || ctx.Err() != nil || source == nil || maxCapsule <= 0 || maxTotal <= 0 {
		return p, errHeader
	}
	r := bounded.Reader{Context: ctx, Source: source}
	var fixed [labContainerFixed]byte
	if maxTotal < int64(len(fixed)) {
		return p, errHeader
	}
	if _, err := io.ReadFull(r, fixed[:]); err != nil || string(fixed[:4]) != "QLC1" {
		return p, errHeader
	}
	hlen := int(binary.BigEndian.Uint16(fixed[4:6]))
	size := binary.BigEndian.Uint64(fixed[6:14])
	if hlen < headerFixed+32 || hlen > headerFixed+32*labSlotLimit || (hlen-headerFixed)%32 != 0 || size == 0 || size > uint64(maxCapsule) {
		return p, errHeader
	}
	slots := (hlen - headerFixed) / 32
	n := labPrefixSize(hlen, slots)
	if maxTotal < int64(n) || size > uint64(maxTotal-int64(n)) {
		return p, errHeader
	}
	p.Header = make([]byte, hlen)
	if _, err := io.ReadFull(r, p.Header); err != nil {
		return LabContainerPrefix{}, errHeader
	}
	h, err := DecodeLabHeader(p.Header)
	if err != nil || len(h.Recipients) != slots {
		return LabContainerPrefix{}, errHeader
	}
	p.CapsuleBytes = int64(size)
	copy(p.CapsuleDigest[:], fixed[14:])
	p.Envelopes = make([][]byte, slots)
	for i := range p.Envelopes {
		p.Envelopes[i] = make([]byte, LabEnvelopeBytes)
		if _, err := io.ReadFull(r, p.Envelopes[i]); err != nil {
			return LabContainerPrefix{}, errHeader
		}
	}
	p.PublicKey = make([]byte, LabSignerBytes)
	p.Signature = make([]byte, LabSignatureBytes)
	for _, part := range [][]byte{p.PublicKey, p.Signature} {
		if _, err := io.ReadFull(r, part); err != nil {
			return LabContainerPrefix{}, errHeader
		}
	}
	if ctx.Err() != nil {
		return LabContainerPrefix{}, errHeader
	}
	return p, nil
}
