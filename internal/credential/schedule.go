//go:build go1.27

package credential

import (
	"errors"
	"sync"
)

var errSchedule = errors.New("file-key schedule refused")

// Purpose fixes what a Schedule may be used for.
type Purpose byte

const (
	// PurposeSeal: only from NewSealer. Each key is issued at most once, so
	// no key can encrypt twice (AM-1 L1-L3).
	PurposeSeal Purpose = 1
	// PurposeOpen: only from OpenLab after Tcom, unwrap and Commit matched.
	// Keys may be re-derived for verification passes; for decryption only.
	PurposeOpen Purpose = 2
)

type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// Schedule is A1's single FK-level key schedule (K9, CR-1, A4):
//
//	PRK_FK = HKDF-Extract(salt = "EGVAULT FK v2", IKM = FK)
//	Commit = Expand(PRK_FK, "commit|" ‖ CoreFull)   internal; never issued
//	K_chunk = Expand(PRK_FK, "chunk|" ‖ contentCtx) content transcript key
//	K_meta  = Expand(PRK_FK, "meta|"  ‖ contentCtx) encrypted metadata key
//
// A1 uses ONE chunk key per seal with per-chunk nonces and the index in the
// AAD; the NEXUS AEGIS-LAB-01 capsule (unchanged) likewise uses one data key
// with random nonces and authenticated record indices. Fresh FK per seal
// (L2) is what prevents key/nonce reuse (ABSOLUTE III 04 §2).
//
// The raw FK and PRK_FK are never returned by an exported function. Close
// clears them and every later call fails. Safe for concurrent use; must not
// be copied (go vet copylocks).
type Schedule struct {
	_       noCopy
	mu      sync.Mutex
	purpose Purpose
	prk     []byte // nil after Close
	content [32]byte
	issued  bool // PurposeSeal: capsule keys already issued
}

func newSchedule(fk []byte, h *Header, p Purpose) (*Schedule, error) {
	if len(fk) != FileKeyBytes || h == nil || (p != PurposeSeal && p != PurposeOpen) {
		return nil, errSchedule
	}
	return &Schedule{purpose: p, prk: prkFK(fk), content: h.contentCtx()}, nil
}

// Purpose reports the schedule's purpose.
func (s *Schedule) Purpose() Purpose { return s.purpose }

// CapsuleKeys returns (chunk, meta) keys for the content capsule. A sealing
// schedule issues them once only.
func (s *Schedule) CapsuleKeys() (chunk, meta []byte, err error) {
	if s == nil {
		return nil, nil, errSchedule
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.prk) != 32 {
		return nil, nil, errSchedule // closed
	}
	if s.purpose == PurposeSeal {
		if s.issued {
			return nil, nil, errSchedule
		}
		s.issued = true
	}
	return expand32(s.prk, labelChunk, s.content[:]), expand32(s.prk, labelMeta, s.content[:]), nil
}

// Close clears and drops PRK_FK (best effort; no erasure guarantee). It is
// idempotent and safe for concurrent use.
func (s *Schedule) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.prk)
	s.prk = nil
}
