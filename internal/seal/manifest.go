package seal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// MaxLabManifestBytes includes framing for the bounded synthetic NMX1 decoder.
const MaxLabManifestBytes = (16 << 20) + 3*nexus.MaxEntries + 8

// labManifestStatement binds exact metadata bytes and a caller-supplied public
// transcript digest. It does not establish that the transcript was verified.
func labManifestStatement(metadata []byte, transcript [32]byte) []byte {
	h := sha256.Sum256(metadata)
	b := []byte("VAULT SEAL MANIFEST LAB 01\x00")
	b = binary.BigEndian.AppendUint64(b, uint64(len(metadata)))
	b = append(b, h[:]...)
	return append(b, transcript[:]...)
}

// VerifyLabManifest checks a trusted detached signature before decoding public
// synthetic metadata. No file data is read, decrypted, written or restored.
// The caller must independently verify the supplied transcript digest.
func VerifyLabManifest(ctx context.Context, metadata []byte, transcript [32]byte, publicKey, signature []byte, trusted *[32]byte) ([]nexus.Entry, error) {
	if ctx == nil || ctx.Err() != nil || trusted == nil || len(metadata) == 0 || len(metadata) > MaxLabManifestBytes {
		return nil, errStatement
	}
	result, err := VerifyLabStatement(labManifestStatement(metadata, transcript), publicKey, signature, trusted)
	if err != nil || !result.Trusted {
		return nil, errStatement
	}
	entries, err := nexus.DecodeLabManifest(ctx, bytes.NewReader(metadata))
	if err != nil || ctx.Err() != nil {
		return nil, errStatement
	}
	return entries, nil
}
