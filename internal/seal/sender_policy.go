package seal

// SenderStatus describes signature evidence only. None of these states
// establishes archive confidentiality, completeness or restoration authority.
type SenderStatus uint8

const (
	SenderRejected SenderStatus = iota
	SenderUnsigned
	SenderSignedUnknown
	SenderSignedPinned
)

// LabSenderPolicy is supplied by the caller, never by untrusted archive
// metadata. Unsigned and unknown senders are rejected by default.
// A nonnil pin always overrides the two permissive flags.
type LabSenderPolicy struct {
	Pinned       *[32]byte
	AllowUnsigned bool
	AllowUnknown  bool
}

// VerifyLabSender applies an explicit trust policy to the existing ML-DSA
// statement verifier. An absent signature and absent key can be admitted only
// by an explicit unsigned policy. Partial or invalid signatures never fall
// back to unsigned. This verifies a caller-supplied statement, not an archive.
// The caller must bind the complete archive transcript and hold inputs immutable.
// Error equality is not a timing guarantee.
func VerifyLabSender(statement, publicKey, signature []byte, policy LabSenderPolicy) (SenderStatus, error) {
	if len(statement) == 0 || len(statement) > maxStatement {
		return SenderRejected, errStatement
	}
	if len(publicKey) == 0 && len(signature) == 0 {
		if policy.Pinned == nil && policy.AllowUnsigned {
			return SenderUnsigned, nil
		}
		return SenderRejected, errStatement
	}
	if len(publicKey) == 0 || len(signature) == 0 {
		return SenderRejected, errStatement
	}
	result, err := VerifyLabStatement(statement, publicKey, signature, policy.Pinned)
	if err != nil || !result.Valid {
		return SenderRejected, errStatement
	}
	if policy.Pinned != nil {
		if !result.Trusted {
			return SenderRejected, errStatement
		}
		return SenderSignedPinned, nil
	}
	if policy.AllowUnknown {
		return SenderSignedUnknown, nil
	}
	return SenderRejected, errStatement
}
