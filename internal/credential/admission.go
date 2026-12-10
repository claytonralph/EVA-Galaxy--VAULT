//go:build go1.27

package credential

import (
	"crypto/ecdh"
	"errors"
	"sync"
)

// ErrAdmission rejects on public inputs only: header bytes, the caller's
// trusted local policy and current local load. It never depends on a
// credential, so distinguishing it from ErrCredential reveals nothing about a
// password or private key (AM-6: public admission separated from
// credential-dependent outcomes). Whether to expose it remotely is a caller
// decision under A2.
var ErrAdmission = errors.New("credential operation not admitted")

const (
	MaxOperationWorkKiBPasses   = 1572864 // per operation: e.g. 8 slots at 64 MiB, or 2 at 256 MiB
	QuantumSlotNominalMemoryKiB = 1024
	// ArgonReserveMarginKiB is added to each Argon2id slot's reservation. The
	// TRINITY III measurement found peak resident growth of about 660, 820 and
	// 910 KiB above the block memory for 64, 128 and 256 MiB (Linux amd64,
	// Go 1.27.4); 2 MiB covers that with margin. Other platforms unmeasured.
	ArgonReserveMarginKiB = 2048
	CeilingConcurrentOperations = 4
	CeilingConcurrentMemoryKiB  = 1 << 20 // 1 GiB
)

var argonMemoryKiB = [...]uint32{65536, 131072, 262144}

// Policy is the caller's trusted local configuration. ExpectedMode comes
// from local configuration, never from the archive's self-description (AM-4).
type Policy struct {
	ExpectedMode     Mode
	MaxSlots         int    // 1..MaxSlots
	MaxMemoryKiB     uint32 // per-slot Argon2id memory ceiling
	MaxWorkKiBPasses uint64 // per-operation aggregate, <= MaxOperationWorkKiBPasses
}

// Cost is computed from public parameters only.
type Cost struct {
	PeakMemoryKiB uint64 // slots run sequentially, so peak = max slot
	WorkKiBPasses uint64 // sum over slots of memory*passes
}

// Admit applies every public check before any credential work: structure,
// declared mode against local policy, revision and chunk rules, per-slot
// profiles and aggregate work. It runs no KDF, KEM or AEAD.
func Admit(h *Header, p Policy) (Cost, error) {
	var c Cost
	if h == nil || p.ExpectedMode != h.Mode || p.MaxSlots < MinSlots || p.MaxSlots > MaxSlots ||
		len(h.Slots) < MinSlots || len(h.Slots) > p.MaxSlots ||
		p.MaxWorkKiBPasses == 0 || p.MaxWorkKiBPasses > MaxOperationWorkKiBPasses {
		return c, ErrAdmission
	}
	wantPolicy := byte(0)
	if h.Mode == Personal || h.Mode == Fortress {
		wantPolicy = PasswordPolicyID
	}
	if h.PasswordPolicy != wantPolicy {
		return c, ErrAdmission // unknown or misplaced password policy
	}
	if h.Revision == 0 || (h.Revision == 1) != (h.PreviousManifest == [ManifestDigestBytes]byte{}) ||
		!h.Profile.chunkRule(h.ChunkBytes, h.ChunkCount) {
		return c, ErrAdmission
	}
	for i := range h.Slots {
		s := &h.Slots[i]
		if s.Type != h.Mode {
			return c, ErrAdmission
		}
		mem := uint64(QuantumSlotNominalMemoryKiB)
		passes := uint64(1)
		if s.Type == Personal || s.Type == Fortress {
			if !admittedArgon(s.Argon) || s.Argon.MemoryKiB > p.MaxMemoryKiB {
				return c, ErrAdmission
			}
			mem, passes = uint64(s.Argon.MemoryKiB), uint64(s.Argon.Passes)
		}
		peak := mem
		if s.Type == Personal || s.Type == Fortress {
			peak += ArgonReserveMarginKiB // measured runtime overhead above the Argon2id block memory
		}
		if (s.Type == Quantum || s.Type == Fortress) && len(s.Enc) != XWingEncBytes {
			return c, ErrAdmission
		}
		c.PeakMemoryKiB = max(c.PeakMemoryKiB, peak)
		c.WorkKiBPasses += mem * passes
	}
	if c.WorkKiBPasses > p.MaxWorkKiBPasses {
		return c, ErrAdmission
	}
	return c, nil
}

func admittedArgon(a ArgonProfile) bool {
	if a.Passes != ArgonPasses || a.Lanes != ArgonLanes {
		return false
	}
	for _, m := range argonMemoryKiB {
		if a.MemoryKiB == m {
			return true
		}
	}
	return false
}

// publicScalar is a fixed, public X25519 scalar used only to test whether an
// encapsulation's X25519 point has small order (X25519 output is all-zero
// exactly for small-order points, for every clamped scalar).
var publicScalar = [32]byte{9: 1, 31: 0x40}

// CheckEncapsulations is a class-P check: it rejects any slot whose X-Wing
// encapsulation contains a small-order X25519 point. Such a slot can only fail
// decapsulation for EVERY private key, so the outcome is computable from public
// bytes alone (ABSOLUTE III 06 §1). Runtime fail-closed handling remains as
// defence in depth for any other decapsulation failure.
func CheckEncapsulations(h *Header) error {
	if h == nil {
		return ErrAdmission
	}
	k, err := ecdh.X25519().NewPrivateKey(publicScalar[:])
	if err != nil {
		return ErrAdmission
	}
	for i := range h.Slots {
		s := &h.Slots[i]
		if s.Type != Quantum && s.Type != Fortress {
			continue
		}
		if len(s.Enc) != XWingEncBytes {
			return ErrAdmission
		}
		pub, err := ecdh.X25519().NewPublicKey(s.Enc[XWingEncBytes-32:])
		if err != nil {
			return ErrAdmission
		}
		if _, err := k.ECDH(pub); err != nil {
			return ErrAdmission
		}
	}
	return nil
}

// Limiter bounds concurrent credential operations (creation AND opening) and
// their summed peak Argon2id memory (AM-5, A5). It bounds the operations that
// share one instance; use SharedLimiter so that every creation and opening in
// a process draws on the same budget. Reservation is non-blocking: when
// the budget is exhausted the operation is refused with ErrAdmission rather
// than queued, so a flood of hostile archives cannot build an unbounded
// backlog. Limits take precedence over work equalisation.
type Limiter struct {
	mu        sync.Mutex
	maxOps    int
	maxMemKiB uint64
	ops       int
	memKiB    uint64
}

// NewLimiter refuses configurations above the laboratory ceilings.
func NewLimiter(maxOps int, maxMemoryKiB uint64) (*Limiter, error) {
	if maxOps < 1 || maxOps > CeilingConcurrentOperations || maxMemoryKiB == 0 || maxMemoryKiB > CeilingConcurrentMemoryKiB {
		return nil, ErrAdmission
	}
	return &Limiter{maxOps: maxOps, maxMemKiB: maxMemoryKiB}, nil
}

func (l *Limiter) reserve(c Cost) (release func(), err error) {
	if l == nil {
		return nil, ErrAdmission // an operation without a limiter is not admitted
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ops+1 > l.maxOps || l.memKiB+c.PeakMemoryKiB > l.maxMemKiB {
		return nil, ErrAdmission
	}
	l.ops++
	l.memKiB += c.PeakMemoryKiB
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.ops--
			l.memKiB -= c.PeakMemoryKiB
			l.mu.Unlock()
		})
	}, nil
}

// InUse reports current reservations (for tests and monitoring).
func (l *Limiter) InUse() (ops int, memoryKiB uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ops, l.memKiB
}
