package aegis

import "context"

// ReadLabPolicy checks the declared count before reading slot descriptors.
// The callback reads bounded metadata only; it must not derive keys or perform
// credential work. The result is a detached snapshot, not authenticated policy.
func ReadLabPolicy(ctx context.Context, mode string, count uint32, budget ArchivePolicyBudget, next func() (LabCredentialPolicy, error)) ([]LabCredentialPolicy, error) {
	if ctx == nil || ctx.Err() != nil || next == nil || count == 0 || count > MaxLabSlots || count > budget.SlotLimit {
		return nil, errPasswordPolicy
	}
	switch mode {
	case "PERSONAL", "QUANTUM", "FORTRESS":
	default:
		return nil, errPasswordPolicy
	}
	out := make([]LabCredentialPolicy, 0, int(count))
	for i := uint32(0); i < count; i++ {
		if ctx.Err() != nil {
			return nil, errPasswordPolicy
		}
		slot, err := next()
		if err != nil || ctx.Err() != nil {
			return nil, errPasswordPolicy
		}
		if slot.Password != nil {
			profile := *slot.Password
			slot.Password = &profile
		}
		out = append(out, slot)
		if AdmitLabArchivePolicy(mode, out, budget) != nil {
			return nil, errPasswordPolicy
		}
	}
	return out, nil
}
