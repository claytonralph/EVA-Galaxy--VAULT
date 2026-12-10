package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/application"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/seal"
)

// Conservative process-local laboratory policy, not an operating-system quota.
var inspectionAdmission = resource.NewAdmission(resource.Limits{Operations: 2, Bytes: 2 * uint64(seal.MaxLabQuantumContainerBytes)})

// Shared process-local declared-cost admission for both read-only commands.
// This is accounting, not measured heap consumption or an OS quota.
const sourcePlanningMemoryAllowance = uint64(nexus.MaxLabStageBytes)

var readOnlyBudget = resource.NewBudgetPool(2, resource.Budget{MemoryBytes: 2 * uint64(seal.MaxLabQuantumContainerBytes), WorkUnits: 2 * uint64(seal.MaxLabQuantumContainerBytes)})

// Reports only facts established by the ciphertext inspection API. In
// particular, the digest is of the inner ciphertext stream, not the QLC1 file.
type inspectionReport struct {
	Format                  string `json:"format"`
	TrustedSignature        string `json:"trusted_signature"`
	CiphertextIntegrity     string `json:"ciphertext_integrity"`
	InnerCiphertextSHA256   string `json:"inner_ciphertext_sha256"`
	InnerCiphertextBytes    int64  `json:"inner_ciphertext_bytes"`
	SenderFingerprintSHA256 string `json:"sender_fingerprint_sha256"`
	CredentialValidity      string `json:"credential_validity"`
	Restorability           string `json:"restorability"`
}

// Only regular laboratory files under a stable caller-controlled input path
// are supported. This does not provide a hostile-filesystem snapshot or
// guarantee cancellation of blocking OS reads.
func inspectQuantumFile(ctx context.Context, path, fingerprint string, out, errOut io.Writer) int {
	var pin [32]byte
	if len(fingerprint) != 64 {
		fmt.Fprintln(errOut, "A trusted sender SHA-256 fingerprint is required (64 hexadecimal characters).")
		return 2
	}
	if _, err := hex.Decode(pin[:], []byte(fingerprint)); err != nil || pin == ([32]byte{}) {
		fmt.Fprintln(errOut, "A valid trusted sender SHA-256 fingerprint is required.")
		return 2
	}
	reject := func() int {
		fmt.Fprintln(errOut, "Laboratory container inspection failed.")
		return 1
	}
	evidence, err := application.InspectAdmittedStableFile(ctx, readOnlyBudget, path, seal.MaxLabQuantumContainerBytes, uint64(seal.MaxLabQuantumContainerBytes), func(r io.Reader, n int64) (seal.InspectionEvidence, error) {
		return seal.InspectLabQuantumAdmitted(ctx, inspectionAdmission, r, n, &pin)
	})
	if err != nil {
		return reject()
	}
	report := inspectionReport{
		Format: "QLC1 laboratory",
		TrustedSignature: "verified",
		CiphertextIntegrity: "verified",
		InnerCiphertextSHA256: hex.EncodeToString(evidence.CiphertextSHA256[:]),
		InnerCiphertextBytes: evidence.CiphertextBytes,
		SenderFingerprintSHA256: hex.EncodeToString(evidence.SignerFingerprint[:]),
		CredentialValidity: "not_checked",
		Restorability: "not_established",
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return reject()
	}
	return 0
}
