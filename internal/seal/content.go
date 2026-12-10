package seal

import (
	"bytes"
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/aegis"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// VerifyLabContentBundle checks exact signed NMX2 metadata against the actual
// authenticated transcript and verifies per-file payload mapping. Public lab
// metadata only; no extraction, key envelope or release format. Inputs must
// remain immutable for the duration of the call.
func VerifyLabContentBundle(ctx context.Context, source io.Reader, key, metadata, publicKey, signature []byte, trusted *[32]byte, budget nexus.RestoreBudget) (BundleEvidence, error) {
	if ctx == nil || ctx.Err() != nil || trusted == nil || len(metadata) == 0 || len(metadata) > nexus.MaxLabContentMetadata || len(publicKey) != 1952 || len(signature) != 3309 {
		return BundleEvidence{}, errStatement
	}
	entries, err := nexus.DecodeLabContentManifest(ctx, bytes.NewReader(metadata), budget)
	if err != nil {
		return BundleEvidence{}, errStatement
	}
	evidence, err := aegis.VerifyLabMappedTranscript(ctx, source, key, entries, budget)
	if err != nil {
		return BundleEvidence{}, errStatement
	}
	result, err := VerifyLabStatement(labManifestStatement(metadata, evidence.CiphertextSHA256), publicKey, signature, trusted)
	if err != nil || !result.Trusted || ctx.Err() != nil {
		return BundleEvidence{}, errStatement
	}
	return BundleEvidence{Transcript: evidence, Entries: len(entries)}, nil
}
