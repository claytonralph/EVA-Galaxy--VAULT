package aegis

// LabCredentialPolicy describes declared protection factors, not evidence that
// credentials were authenticated. It has no persistent format identifiers.
type LabCredentialPolicy struct {
	Mode            string
	Password        *PasswordProfile
	HybridRecipient bool
}

// AdmitLabCredentialPolicy rejects unsupported or contradictory declarations.
// FORTRESS requires both factor descriptors. This is not a credential verifier,
// key combiner or restoration authorisation. It cannot establish that the
// recipient envelope really uses both hybrid KEM components.
func AdmitLabCredentialPolicy(p LabCredentialPolicy, budget PasswordBudget) error {
	switch p.Mode {
	case "PERSONAL":
		if p.Password == nil || p.HybridRecipient {
			return errPasswordPolicy
		}
	case "QUANTUM":
		if p.Password != nil || !p.HybridRecipient {
			return errPasswordPolicy
		}
	case "FORTRESS":
		if p.Password == nil || !p.HybridRecipient {
			return errPasswordPolicy
		}
	default:
		return errPasswordPolicy
	}
	if p.Password != nil {
		return AdmitPasswordProfile(*p.Password, budget)
	}
	return nil
}
