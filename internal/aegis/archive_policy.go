package aegis

// MaxLabSlots is a provisional hard ceiling for declared restoration routes.
const MaxLabSlots = 16

// ArchivePolicyBudget limits declared work, not actual runtime or allocations.
// MemoryPassKiB is the sum of memory KiB times passes over all password slots.
// SlotLimit may be lower than MaxLabSlots; zero allows no slots.
type ArchivePolicyBudget struct {
	Password      PasswordBudget
	SlotLimit     uint32
	MemoryPassKiB uint64
}

// AdmitLabArchivePolicy checks every declared route before any KDF operation.
// This does not parse a header, authenticate credentials, or enforce runtime
// scheduling. The caller must enforce the count before allocating slot storage,
// keep declarations immutable, and separately reserve resources during opening.
func AdmitLabArchivePolicy(mode string, slots []LabCredentialPolicy, budget ArchivePolicyBudget) error {
	if len(slots) == 0 || len(slots) > MaxLabSlots || uint64(len(slots)) > uint64(budget.SlotLimit) {
		return errPasswordPolicy
	}
	remaining := budget.MemoryPassKiB
	for _, slot := range slots {
		if slot.Mode != mode || AdmitLabCredentialPolicy(slot, budget.Password) != nil {
			return errPasswordPolicy
		}
		if slot.Password != nil {
			work := uint64(slot.Password.MemoryKiB) * uint64(slot.Password.Passes)
			if work > remaining {
				return errPasswordPolicy
			}
			remaining -= work
		}
	}
	return nil
}
