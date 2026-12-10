package aegis

import "sync"

// PasswordAdmission reserves declared memory and lanes across concurrent lab
// operations. This is accounting, not an OS allocation or a KDF implementation.
// It must not be copied after first use.
type PasswordAdmission struct {
	mu         sync.Mutex
	capacity   PasswordBudget
	usedMemory uint32
	usedLanes  uint8
}

func NewPasswordAdmission(capacity PasswordBudget) *PasswordAdmission {
	return &PasswordAdmission{capacity: capacity}
}

// TryReserve returns an idempotent release callback. No wait or downgrade.
func (a *PasswordAdmission) TryReserve(p PasswordProfile) (func(), error) {
	if a == nil {
		return nil, errPasswordPolicy
	}
	a.mu.Lock()
	if err := AdmitPasswordProfile(p, PasswordBudget{MemoryKiB: a.capacity.MemoryKiB - a.usedMemory, MaxLanes: a.capacity.MaxLanes - a.usedLanes}); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	a.usedMemory += p.MemoryKiB
	a.usedLanes += p.Lanes
	a.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() { a.mu.Lock(); defer a.mu.Unlock(); a.usedMemory -= p.MemoryKiB; a.usedLanes -= p.Lanes })
	}, nil
}
