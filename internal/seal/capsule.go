package seal

import (
	"context"
	"encoding/binary"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// A provisional, read-only laboratory capsule for the existing VEIL bundle.
// This is not a production .eva format. Only synthetic tests assemble capsules.
// Layout: VLC1 || envelope length (u32 BE) || commitment (32) || public key
// (1952) || signature (3309) || encrypted metadata || ciphertext to EOF.
// Every variable field is either fixed-size or bounded before allocation.
const capsulePrefixBytes = 8 + 32 + 1952 + 3309

type capsuleHeader struct {
	commitment [32]byte
	publicKey  [1952]byte
	signature  [3309]byte
	envelope   []byte
}

func readLabCapsuleHeader(ctx context.Context, source io.Reader) (capsuleHeader, error) {
	r := bounded.Reader{Context: ctx, Source: source}
	var fixed [8]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil || string(fixed[:4]) != "VLC1" {
		return capsuleHeader{}, errStatement
	}
	n := binary.BigEndian.Uint32(fixed[4:])
	if n < 8+privateOverhead || n > maxPrivateMetadata+privateOverhead {
		return capsuleHeader{}, errStatement
	}
	var h capsuleHeader
	for _, field := range [][]byte{h.commitment[:], h.publicKey[:], h.signature[:]} {
		if _, err := io.ReadFull(r, field); err != nil {
			return capsuleHeader{}, errStatement
		}
	}
	h.envelope = make([]byte, int(n))
	if _, err := io.ReadFull(r, h.envelope); err != nil || ctx.Err() != nil {
		return capsuleHeader{}, errStatement
	}
	return h, nil
}

// InspectLabCapsule checks a complete single-stream capsule without credentials.
// The result is signature/byte attestation only, not proof of decryptability.
// The caller supplies independent signer trust and the ciphertext budget.
func InspectLabCapsule(ctx context.Context, source io.Reader, trusted *[32]byte, maxBytes int64) (InspectionEvidence, error) {
	if ctx == nil || ctx.Err() != nil || trusted == nil || maxBytes <= 0 || maxBytes > MaxLabInspectionBytes {
		return InspectionEvidence{}, errStatement
	}
	h, err := readLabCapsuleHeader(ctx, source)
	if err != nil {
		return InspectionEvidence{}, errStatement
	}
	return InspectLabPrivateBundle(ctx, source, h.envelope, h.publicKey[:], h.signature[:], h.commitment, trusted, maxBytes)
}

// VerifyLabCapsule checks the complete single-stream capsule using supplied
// laboratory keys and independent signer trust. No plaintext or files returned.
// There is no credential derivation, writing, extraction or RELIC processing.
func VerifyLabCapsule(ctx context.Context, source io.Reader, dataKey, metadataKey []byte, trusted *[32]byte, budget nexus.RestoreBudget) (BundleEvidence, error) {
	if ctx == nil || ctx.Err() != nil || trusted == nil || len(dataKey) != 32 || len(metadataKey) != 32 {
		return BundleEvidence{}, errStatement
	}
	h, err := readLabCapsuleHeader(ctx, source)
	if err != nil {
		return BundleEvidence{}, errStatement
	}
	return VerifyLabPrivateBundle(ctx, source, dataKey, metadataKey, h.envelope, h.publicKey[:], h.signature[:], h.commitment, trusted, budget)
}

// BrowsePublicFixtureCapsule returns authenticated path/type/size metadata only
// after complete mapped-content verification. Synthetic callers only; no
// plaintext payload, extraction, new format, or operational credential route.
func BrowsePublicFixtureCapsule(ctx context.Context, source io.Reader, dataKey, metadataKey []byte, trusted *[32]byte, budget nexus.RestoreBudget) ([]nexus.PlannedEntry, error) {
	if ctx == nil || ctx.Err() != nil || source == nil || trusted == nil || len(dataKey) != 32 || len(metadataKey) != 32 {
		return nil, errStatement
	}
	// Deliberately retain the desktop fixture's small metadata and content bounds.
	budget.Entries = min(budget.Entries, 64)
	budget.TotalBytes = min(budget.TotalBytes, 48<<20)
	budget.FileBytes = min(budget.FileBytes, 48<<20)
	h, err := readLabCapsuleHeader(ctx, source)
	if err != nil {
		return nil, errStatement
	}
	_, entries, err := verifyLabPrivateEntries(ctx, source, dataKey, metadataKey, h.envelope, h.publicKey[:], h.signature[:], h.commitment, trusted, budget)
	if err != nil {
		return nil, err
	}
	plan := make([]nexus.PlannedEntry, len(entries))
	for i, entry := range entries {
		plan[i] = entry.PlannedEntry
	}
	return nexus.PlanLabRestore(ctx, plan, budget)
}
