// Package monolith is an isolated framing experiment, not an allocated format.
// It does not derive keys, perform credential processing or publish plaintext.
package monolith

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	PrefixSize    = 12
	TagSize       = 16
	MaxCiphertext = (1 << 20) + TagSize
	MaxRecords    = uint64(1<<32) - 1
)

var ErrFrame = errors.New("monolith lab: invalid frame")

// Limits are independently admitted from an authenticated candidate header.
// CipherBytes includes frame prefixes, but excludes the external signed header.
type Limits struct{ Records, CipherBytes uint64 }

// Prefix is the proposed public fixed-width sequence and ciphertext length.
func Prefix(index uint64, size uint32) [PrefixSize]byte {
	var p [PrefixSize]byte
	binary.BigEndian.PutUint64(p[:8], index)
	binary.BigEndian.PutUint32(p[8:], size)
	return p
}

// AAD is an unallocated experimental encoding. HH must come from the actual
// authenticated canonical header, never from untrusted UI or a frame field.
func AAD(hh [32]byte, prefix [PrefixSize]byte) []byte {
	out := make([]byte, 0, len("EGV-MONOLITH-LAB-AAD-1|")+32+PrefixSize)
	out = append(out, "EGV-MONOLITH-LAB-AAD-1|"...)
	out = append(out, hh[:]...)
	return append(out, prefix[:]...)
}

// Authenticate must verify AEAD for exactly the index, AAD and ciphertext,
// then check the private record grammar, returning whether it is the terminal
// record. It MUST NOT publish or expose plaintext. No key schedule is defined
// here. The callback and reader are trusted synchronous components.
type Authenticate func(index uint64, aad, ciphertext []byte) (terminal bool, err error)

// Validate checks exact sequence, length, count, byte budget, terminal position
// and EOF. It allocates one bounded ciphertext buffer, reused across frames.
// It is not a complete archive verifier: external signature, committed keys,
// logical manifest, resource admission and publication are separate obligations.
func Validate(r io.Reader, hh [32]byte, limits Limits, authenticate Authenticate) error {
	if r == nil || authenticate == nil || limits.Records == 0 || limits.Records > MaxRecords || limits.CipherBytes < limits.Records*(PrefixSize+TagSize+1) || limits.CipherBytes > limits.Records*(PrefixSize+MaxCiphertext) {
		return ErrFrame
	}
	remaining := limits.CipherBytes
	buf := make([]byte, MaxCiphertext)
	for i := uint64(0); i < limits.Records; i++ {
		var p [PrefixSize]byte
		if remaining < PrefixSize || readFull(r, p[:]) != nil {
			return ErrFrame
		}
		remaining -= PrefixSize
		n := uint64(binary.BigEndian.Uint32(p[8:]))
		if binary.BigEndian.Uint64(p[:8]) != i || n <= TagSize || n > MaxCiphertext || n > remaining {
			return ErrFrame
		}
		if readFull(r, buf[:int(n)]) != nil {
			return ErrFrame
		}
		remaining -= n
		terminal, err := authenticate(i, AAD(hh, p), buf[:int(n)])
		if err != nil || terminal != (i == limits.Records-1) {
			return ErrFrame
		}
	}
	if remaining != 0 {
		return ErrFrame
	}
	// Require explicit EOF; a zero-length successful Read is not EOF.
	var extra [1]byte
	n, err := r.Read(extra[:])
	if n != 0 || err != io.EOF {
		return ErrFrame
	}
	return nil
}

func readFull(r io.Reader, b []byte) error {
	for len(b) > 0 {
		n, err := r.Read(b)
		if n < 0 || n > len(b) {
			return ErrFrame
		}
		b = b[n:]
		if err != nil && err != io.EOF {
			return ErrFrame
		}
		if len(b) == 0 {
			return nil
		}
		if err != nil || n == 0 {
			return ErrFrame
		}
	}
	return nil
}
