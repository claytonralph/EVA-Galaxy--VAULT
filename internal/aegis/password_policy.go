package aegis

import "errors"

// PasswordProfile is a provisional resource policy for the reviewed Argon2id
// laboratory profiles. It does not derive keys or authenticate credentials.
type PasswordProfile struct {
	MemoryKiB   uint32
	Passes      uint32
	Lanes       uint8
	SaltBytes   uint8
	OutputBytes uint8
}

// PasswordBudget is supplied by the caller's local resource admission policy.
// MemoryKiB is a per-operation budget, not a process-wide memory reservation.
type PasswordBudget struct {
	MemoryKiB uint32
	MaxLanes  uint8
}

var errPasswordPolicy = errors.New("password profile rejected")

// AdmitPasswordProfile accepts only the three experimentally verified profiles.
// It never silently lowers a parameter to fit local resources.
func AdmitPasswordProfile(p PasswordProfile, b PasswordBudget) error {
	if p.Passes != 3 || p.Lanes != 4 || p.SaltBytes != 16 || p.OutputBytes != 32 {
		return errPasswordPolicy
	}
	switch p.MemoryKiB {
	case 65536, 131072, 262144:
	default:
		return errPasswordPolicy
	}
	if p.MemoryKiB > b.MemoryKiB || p.Lanes > b.MaxLanes {
		return errPasswordPolicy
	}
	return nil
}
