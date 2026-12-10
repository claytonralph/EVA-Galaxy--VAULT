// Package seal contains experimental public-metadata signature verification.
package seal

import (
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
)

const labContext = "EVA-GALAXY VAULT SEAL LAB 01"
const maxStatement = 1 << 20

var errStatement = errors.New("signature statement rejected")

type Result struct {
	Valid       bool
	Trusted     bool
	Fingerprint [32]byte
}

// VerifyLabStatement verifies a detached ML-DSA-65 signature over public
// synthetic metadata. A valid signature is not proof of trusted identity.
// Trust must come from an independently established fingerprint. Not an archive
// signing API or final transcript format.
func VerifyLabStatement(statement, publicKey, signature []byte, trusted *[32]byte) (Result, error) {
	if len(statement) == 0 || len(statement) > maxStatement || len(publicKey) != 1952 || len(signature) != 3309 {
		return Result{}, errStatement
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey)
	if err != nil {
		return Result{}, errStatement
	}
	if err := mldsa.Verify(pk, statement, signature, &mldsa.Options{Context: labContext}); err != nil {
		return Result{}, errStatement
	}
	fp := sha256.Sum256(publicKey)
	return Result{Valid: true, Trusted: trusted != nil && *trusted == fp, Fingerprint: fp}, nil
}
