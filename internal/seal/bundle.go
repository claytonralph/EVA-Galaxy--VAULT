package seal

import (
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/aegis"
)

// BundleEvidence summarises a verified synthetic transcript and its signed
// metadata. This is not a complete archive or permission to extract files.
type BundleEvidence struct {
	Transcript aegis.TranscriptEvidence
	Entries    int
}

// VerifyLabBundle derives the commitment from the stream actually verified,
// rather than trusting a supplied digest. NMX1 has no per-file payload mapping;
// this does not establish that payload bytes correspond to individual paths.
// Inputs must remain immutable for the duration of the call.
func VerifyLabBundle(ctx context.Context, source io.Reader, key, metadata, publicKey, signature []byte, trusted *[32]byte) (BundleEvidence, error) {
	if ctx == nil || ctx.Err() != nil || trusted == nil || len(metadata) == 0 || len(metadata) > MaxLabManifestBytes || len(publicKey) != 1952 || len(signature) != 3309 {
		return BundleEvidence{}, errStatement
	}
	evidence, err := aegis.VerifyLabTranscript(ctx, source, key)
	if err != nil {
		return BundleEvidence{}, errStatement
	}
	entries, err := VerifyLabManifest(ctx, metadata, evidence.CiphertextSHA256, publicKey, signature, trusted)
	if err != nil || ctx.Err() != nil {
		return BundleEvidence{}, errStatement
	}
	return BundleEvidence{Transcript: evidence, Entries: len(entries)}, nil
}
