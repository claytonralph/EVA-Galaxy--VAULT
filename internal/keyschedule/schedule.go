//go:build go1.27

// Package keyschedule provides a laboratory HKDF adapter, not an archive
// format or a proof of key commitment.
package keyschedule

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

type Role byte

const (
	Commitment Role = 1
	Metadata   Role = 2
	Manifest   Role = 3
	Chunk      Role = 4

	MaxLabChunkIndex = 65535
)

var errSchedule = errors.New("key schedule rejected")

// DeriveLabKey derives a 32-byte role-specific key from a fresh random
// 32-byte archive file key, independent 32-byte salt and a canonical context
// digest. The caller owns context construction, key lifetime and use limits.
// The chunk index is a provisional laboratory bound, not a format limit.
// No forward-security, secure-erasure or commitment claim is made.
func DeriveLabKey(fileKey, salt []byte, context [32]byte, role Role, index uint32) ([]byte, error) {
	if len(fileKey) != 32 || len(salt) != 32 {
		return nil, errSchedule
	}
	switch role {
	case Commitment, Metadata, Manifest:
		if index != 0 {
			return nil, errSchedule
		}
	case Chunk:
		if index > MaxLabChunkIndex {
			return nil, errSchedule
		}
	default:
		return nil, errSchedule
	}
	info := append([]byte("EVA-GALAXY VAULT/lab-key-schedule/v1\x00"), context[:]...)
	info = append(info, byte(role))
	info = binary.BigEndian.AppendUint32(info, index)
	out, err := hkdf.Key(sha256.New, fileKey, salt, string(info), 32)
	if err != nil {
		return nil, errSchedule
	}
	return out, nil
}
