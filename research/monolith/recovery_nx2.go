//go:build go1.27

package monolith

// GUARDIAN VII adapter for NX2 authenticated extraction. A receipt is local
// accounting evidence only. Reconciliation must compare a freshly authenticated
// catalogue with both the receipt and a complete rooted readback of the tree.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

type VerifiedTreeEntry struct {
	Path   string
	Kind   byte
	Size   uint64
	Digest [32]byte
}

// Entries must be in strict lexical order, as in an authenticated NX2 catalogue.
func FingerprintVerifiedEntries(entries []VerifiedTreeEntry, valid func(string) bool) (TreeFingerprint, error) {
	var fp TreeFingerprint
	if valid == nil || len(entries) > MaxEntriesLab {
		return fp, ErrRecovery
	}
	h := sha256.New()
	h.Write([]byte("EVA-GUARDIAN-LAB-TREE-1\x00"))
	var last string
	for _, e := range entries {
		if !valid(e.Path) || len(e.Path) > 65535 || e.Path <= last {
			return TreeFingerprint{}, ErrRecovery
		}
		last = e.Path
		var hdr [11]byte
		hdr[0] = e.Kind
		binary.BigEndian.PutUint16(hdr[1:3], uint16(len(e.Path)))
		switch e.Kind {
		case KindDirectory:
			if e.Size != 0 || e.Digest != ([32]byte{}) {
				return TreeFingerprint{}, ErrRecovery
			}
		case KindFile:
			if e.Size > ^uint64(0)-fp.Bytes {
				return TreeFingerprint{}, ErrRecovery
			}
			fp.Bytes += e.Size
			binary.BigEndian.PutUint64(hdr[3:], e.Size)
		default:
			return TreeFingerprint{}, ErrRecovery
		}
		h.Write(hdr[:])
		h.Write([]byte(e.Path))
		if e.Kind == KindFile {
			h.Write(e.Digest[:])
		}
		fp.Entries++
	}
	copy(fp.Digest[:], h.Sum(nil))
	return fp, nil
}

// GVP2 is an NX2-local prepared receipt, separate from GVP1. The binding
// identifies the exact inspected signed archive. This is a checksum, not a MAC.
func encodeNX2Prepared(i recoveryIntent, fp TreeFingerprint, binding [32]byte) []byte {
	b := encodePrepared(i, fp)[:68]
	copy(b, "GVP2")
	b = append(b, binding[:]...)
	h := sha256.New()
	h.Write(i.encode())
	h.Write(b)
	return append(b, h.Sum(nil)...)
}
func decodeNX2Prepared(b []byte, i recoveryIntent) (fp TreeFingerprint, binding [32]byte, err error) {
	if len(b) != 132 || string(b[:4]) != "GVP2" || !bytes.Equal(b[4:20], i.ID[:]) {
		return fp, binding, ErrRecovery
	}
	fp.Entries = binary.BigEndian.Uint64(b[20:28])
	fp.Bytes = binary.BigEndian.Uint64(b[28:36])
	copy(fp.Digest[:], b[36:68])
	copy(binding[:], b[68:100])
	if fp.Entries > MaxEntriesLab || fp.Bytes > i.Charge || binding == ([32]byte{}) || !bytes.Equal(b, encodeNX2Prepared(i, fp, binding)) {
		return TreeFingerprint{}, [32]byte{}, ErrRecovery
	}
	return fp, binding, nil
}

// RunNX2Extraction holds the session lock throughout a single signed archive
// extraction. The existing NX2 transaction owns journal Begin/Finish and the
// exclusive rename. Hooks surround those operations with durable intent and
// prepared readback. The callback is trusted internal code, not a public wire API.
func (s *RecoverySession) RunNX2Extraction(ctx context.Context, dest string, valid func(string) bool, key func(string) string, run func(*resource.LifecycleJournal, func(resource.JournalID, uint64) error, func(TreeFingerprint, [32]byte) error) (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stagePrefix != ".eva-nx2-stage-" || ctx == nil || valid == nil || key == nil || run == nil {
		return ErrRecovery
	}
	st, e := s.status()
	if e != nil || st.IntentPresent {
		return errors.Join(ErrRecovery, e)
	}
	var intent recoveryIntent
	begun := false
	attempted := false
	begin := func(id resource.JournalID, charge uint64) error {
		if attempted || ctx.Err() != nil {
			return ErrRecovery
		}
		attempted = true
		intent = recoveryIntent{id, charge, dest}
		if !intent.valid() {
			return ErrRecovery
		}
		state, _, e := s.j.Operation(id)
		if e != nil || state != resource.OperationAbsent {
			return ErrRecovery
		}
		for _, n := range []string{s.stagePrefix + hex.EncodeToString(id[:]), dest} {
			exists, e := s.exists(n)
			if e != nil || exists {
				return ErrRecovery
			}
		}
		if e = s.writeIntent(intent); e != nil {
			return errors.Join(ErrRecovery, e)
		}
		begun = true
		return nil
	}
	prepare := func(fp TreeFingerprint, binding [32]byte) error {
		if !begun || ctx.Err() != nil || binding == ([32]byte{}) {
			return ErrRecovery
		}
		// Complete readback against the authenticated catalogue before publication.
		got, e := readTreeFingerprintWithRules(ctx, s.root, s.stagePrefix+hex.EncodeToString(intent.ID[:]), fp, valid, key)
		if e != nil || got != fp {
			return errors.Join(ErrRecovery, e)
		}
		b := encodeNX2Prepared(intent, fp, binding)
		if s.receiptKey != ([32]byte{}) {
			b = s.sealReceipt(b, "GVP3", s.intentRecord(intent))
		}
		return s.appendPrepared(intent, fp, b)
	}
	published, err := run(s.j, begin, prepare)
	if !begun {
		if attempted {
			return errors.Join(ErrRecovery, err)
		}
		return err
	}
	st, e = s.status()
	// Any error after publication or uncertainty leaves receipt and accounting.
	if e != nil || !st.IntentPresent || st.ID != intent.ID || st.StagePresent || st.State == resource.OperationPending || st.State == resource.OperationRetained || published != st.DestinationPresent || (published && (!st.Prepared || err != nil)) {
		return errors.Join(ErrRecovery, err, e)
	}
	if e = s.syncParent(); e == nil {
		e = s.root.Remove(s.receipt)
	}
	if e == nil {
		e = s.syncParent()
	}
	if e != nil {
		return errors.Join(ErrRecovery, err, e)
	}
	return err
}

// ReconcileNX2Published is deliberately unavailable through the fixture-only
// ReconcilePublished method. expected must come from a fresh signed/credentialed
// full archive pass; the local checksum is not an authenticity claim.
func (s *RecoverySession) ReconcileNX2Published(ctx context.Context, id resource.JournalID, owner bool, expected TreeFingerprint, binding [32]byte, valid func(string) bool, key func(string) string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stagePrefix != ".eva-nx2-stage-" || !owner || ctx == nil || valid == nil || key == nil {
		return ErrRecovery
	}
	st, e := s.status()
	if e != nil || !st.IntentPresent || st.ID != id || st.StagePresent || !st.DestinationPresent || !st.Prepared || st.State == resource.OperationAbsent || expected != st.Fingerprint || binding != st.ArchiveBinding || binding == ([32]byte{}) {
		return errors.Join(ErrRecovery, e)
	}
	got, e := readTreeFingerprintWithRules(ctx, s.root, st.Destination, expected, valid, key)
	if e != nil || got != expected || ctx.Err() != nil {
		return errors.Join(ErrRecovery, e, ctx.Err())
	}
	return s.clearAccounting(st)
}
