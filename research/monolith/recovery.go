package monolith

// GUARDIAN VII: isolated recovery experiment. A dedicated private parent is
// required, with no nonparticipating writers or lock-file replacement. No
// credential, format allocation, automatic deletion or production authority.
import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/fsidentity"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

var ErrRecovery = errors.New("monolith lab: recovery required or uncertain")

const receiptName = ".eva-transaction"
const lockName = ".eva-recovery.lock"
const journalName = ".eva-recovery.journal"
const receiptLimit = 4096

type recoveryIntent struct {
	ID          resource.JournalID
	Charge      uint64
	Destination string
}

func (i recoveryIntent) stage() string { return ".eva-monolith-" + hex.EncodeToString(i.ID[:]) }
func (i recoveryIntent) valid() bool {
	return i.ID != (resource.JournalID{}) && i.Charge > 0 && validPath(i.Destination) && !strings.Contains(i.Destination, "/") && !strings.HasPrefix(fold(i.Destination), ".eva-") && len(i.Destination) <= receiptLimit-62
}
func (i recoveryIntent) encode() []byte {
	b := make([]byte, 30+len(i.Destination))
	copy(b, "GVR1")
	copy(b[4:20], i.ID[:])
	binary.BigEndian.PutUint64(b[20:28], i.Charge)
	binary.BigEndian.PutUint16(b[28:30], uint16(len(i.Destination)))
	copy(b[30:], i.Destination)
	h := sha256.Sum256(b)
	return append(b, h[:]...)
}
func decodeIntent(b []byte) (recoveryIntent, error) {
	var i recoveryIntent
	if len(b) < 63 || len(b) > receiptLimit || string(b[:4]) != "GVR1" || int(binary.BigEndian.Uint16(b[28:30])) != len(b)-62 {
		return i, ErrRecovery
	}
	h := sha256.Sum256(b[:len(b)-32])
	if !bytes.Equal(h[:], b[len(b)-32:]) {
		return i, ErrRecovery
	}
	copy(i.ID[:], b[4:20])
	i.Charge = binary.BigEndian.Uint64(b[20:28])
	i.Destination = string(b[30 : len(b)-32])
	if !i.valid() {
		return recoveryIntent{}, ErrRecovery
	}
	return i, nil
}

type RecoverySession struct {
	mu                            sync.Mutex
	root                          *os.Root
	lock                          *os.File
	j                             *resource.LifecycleJournal
	parent                        string
	receipt, journal, stagePrefix string
	syncDirectory                 func(string) error
	receiptKey                    [32]byte
}
type RecoveryStatus struct {
	IntentPresent, StagePresent, DestinationPresent bool
	ID                                              resource.JournalID
	Charge                                          uint64
	Stage, Destination                              string
	Prepared                                        bool
	Fingerprint                                     TreeFingerprint
	ArchiveBinding                                  [32]byte
	State                                           resource.OperationState
	Accounting                                      resource.JournalSnapshot
}

// OpenRecoverySession owns a separate lab journal, never a legacy VJ01 file.
// A kernel advisory lock is held for the lifetime of the session. Other
// participants must use this API. Never delete or replace its lock file.
func OpenRecoverySession(parent string) (*RecoverySession, error) {
	return openRecoverySession(parent, receiptName, journalName, ".eva-monolith-", nil)
}

// OpenNX2RecoverySession shares the GUARDIAN VII lock and accounting protocol,
// but isolates NX2 intents and stage names from synthetic MONOLITH receipts.
func OpenNX2RecoverySession(parent string, syncDirectory func(string) error, keys ...[32]byte) (*RecoverySession, error) {
	if syncDirectory == nil || len(keys) > 1 || (len(keys) == 1 && keys[0] == ([32]byte{})) {
		return nil, ErrRecovery
	}
	s, e := openRecoverySession(parent, ".eva-nx2-transaction", ".eva-nx2-recovery.vj01", ".eva-nx2-stage-", syncDirectory)
	if e == nil && len(keys) == 1 {
		s.receiptKey = keys[0]
	}
	return s, e
}
func openRecoverySession(parent, receipt, journal, stagePrefix string, syncDirectory func(string) error) (*RecoverySession, error) {
	if !nativePublishSupported && syncDirectory == nil {
		return nil, ErrPublishUnsupported
	}
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return nil, ErrRecovery
	}
	before, e := fsidentity.Lstat(parent)
	if e != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, ErrRecovery
	}
	root, e := os.OpenRoot(parent)
	if e != nil {
		return nil, e
	}
	s := &RecoverySession{root: root, parent: parent, receipt: receipt, journal: journal, stagePrefix: stagePrefix, syncDirectory: syncDirectory}
	fail := func(e error) (*RecoverySession, error) { s.Close(); return nil, e }
	got, e := root.Stat(".")
	if e != nil || !os.SameFile(before, got) {
		return fail(ErrRecovery)
	}
	// Open without truncation; reject substituted names before and after lock.
	if prior, err := root.Lstat(lockName); err == nil && !prior.Mode().IsRegular() || err != nil && !os.IsNotExist(err) {
		return fail(ErrRecovery)
	}
	s.lock, e = root.OpenFile(lockName, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return fail(e)
	}
	f, e := s.lock.Stat()
	if e != nil || !f.Mode().IsRegular() {
		return fail(ErrRecovery)
	}
	n, e := root.Lstat(lockName)
	if e != nil || !n.Mode().IsRegular() || !os.SameFile(f, n) {
		return fail(ErrRecovery)
	}
	if e = acquireRecoveryLock(s.lock); e != nil {
		return fail(errors.Join(resource.ErrAdmission, e))
	}
	n, e = root.Lstat(lockName)
	if e != nil || !n.Mode().IsRegular() || !os.SameFile(f, n) {
		return fail(ErrRecovery)
	}
	if _, err := root.Lstat(s.receipt); !os.IsNotExist(err) {
		if jinfo, je := root.Lstat(s.journal); je != nil || !jinfo.Mode().IsRegular() {
			return fail(ErrRecovery)
		}
	}
	s.j, e = resource.OpenLifecycleJournal(filepath.Join(parent, s.journal))
	if e != nil {
		return fail(e)
	}
	if e = s.syncParent(); e != nil {
		return fail(e)
	}
	return s, nil
}
func (s *RecoverySession) syncParent() error {
	if s.syncDirectory != nil {
		a, e := s.root.Stat(".")
		b, e2 := fsidentity.Lstat(s.parent)
		if e != nil || e2 != nil || !b.IsDir() || !os.SameFile(a, b) {
			return ErrRecovery
		}
		return s.syncDirectory(s.parent)
	}
	f, e := s.root.Open(".")
	if e != nil {
		return e
	}
	return errors.Join(f.Sync(), f.Close())
}
func (s *RecoverySession) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var e error
	clear(s.receiptKey[:])
	if s.j != nil {
		e = s.j.Close()
		s.j = nil
	}
	if s.root != nil {
		e = errors.Join(e, s.root.Close())
		s.root = nil
	}
	if s.lock != nil {
		e = errors.Join(e, s.lock.Close())
		s.lock = nil
	}
	return e
}
func (s *RecoverySession) exists(name string) (bool, error) {
	_, e := s.root.Lstat(name)
	if os.IsNotExist(e) {
		return false, nil
	}
	return e == nil, e
}
func (s *RecoverySession) readReceipt() (i recoveryIntent, fp TreeFingerprint, binding [32]byte, prepared, found bool, err error) {
	before, e := s.root.Lstat(s.receipt)
	if os.IsNotExist(e) {
		return
	}
	found = true
	if e != nil || !before.Mode().IsRegular() || before.Size() > receiptLimit {
		err = ErrRecovery
		return
	}
	f, e := s.root.Open(s.receipt)
	if e != nil {
		err = e
		return
	}
	opened, e := f.Stat()
	if e != nil || !os.SameFile(before, opened) {
		f.Close()
		err = ErrRecovery
		return
	}
	b, e := io.ReadAll(io.LimitReader(f, receiptLimit+1))
	ce := f.Close()
	if e != nil || ce != nil || int64(len(b)) != before.Size() {
		err = ErrRecovery
		return
	}
	after, e := s.root.Lstat(s.receipt)
	if e != nil || !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		err = ErrRecovery
		return
	}
	if len(b) < 63 {
		err = ErrRecovery
		return
	}
	n := 62 + int(binary.BigEndian.Uint16(b[28:30]))
	if n > len(b) {
		err = ErrRecovery
		return
	}
	intentBytes := b[:n]
	if s.receiptKey != ([32]byte{}) {
		intentBytes, err = s.unsealReceipt(intentBytes, "GVR2", "GVR1", nil)
		if err != nil {
			return
		}
	}
	i, err = decodeIntent(intentBytes)
	if err != nil {
		return
	}
	if n != len(b) {
		if s.stagePrefix == ".eva-nx2-stage-" {
			preparedBytes := b[n:]
			if s.receiptKey != ([32]byte{}) {
				preparedBytes, err = s.unsealReceipt(preparedBytes, "GVP3", "GVP2", b[:n])
				if err != nil {
					return
				}
			}
			fp, binding, err = decodeNX2Prepared(preparedBytes, i)
		} else {
			fp, err = decodePrepared(b[n:], i)
		}
		prepared = err == nil
	}
	return
}
func (s *RecoverySession) writeIntent(i recoveryIntent) error {
	f, e := s.root.OpenFile(s.receipt, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	b := s.intentRecord(i)
	n, e := f.Write(b)
	if n != len(b) && e == nil {
		e = io.ErrShortWrite
	}
	e = errors.Join(e, f.Sync(), f.Close())
	if e != nil {
		return e
	}
	return s.syncParent()
}
func (s *RecoverySession) status() (RecoveryStatus, error) {
	var r RecoveryStatus
	if s.root == nil || s.j == nil {
		return r, ErrRecovery
	}
	var e error
	r.Accounting, e = s.j.Snapshot()
	if e != nil {
		return r, e
	}
	i, fp, binding, prepared, found, e := s.readReceipt()
	r.Prepared, r.Fingerprint, r.ArchiveBinding = prepared, fp, binding
	r.IntentPresent = found
	if e != nil {
		return r, e
	}
	if !found {
		if r.Accounting.Pending != 0 || r.Accounting.Retained != 0 || r.Accounting.DiskBytes != 0 {
			return r, ErrRecovery
		}
		return r, nil
	}
	r.ID, r.Charge, r.Stage, r.Destination = i.ID, i.Charge, s.stagePrefix+hex.EncodeToString(i.ID[:]), i.Destination
	var charge uint64
	r.State, charge, e = s.j.Operation(i.ID)
	if e != nil {
		return r, e
	}
	if (r.State == resource.OperationCompleted && charge != i.Charge) || (r.Prepared && r.State == resource.OperationAbsent) {
		return r, ErrRecovery
	}
	if r.State == resource.OperationPending || r.State == resource.OperationRetained {
		if charge != i.Charge || r.Accounting.Pending+r.Accounting.Retained != 1 || r.Accounting.DiskBytes != charge {
			return r, ErrRecovery
		}
	} else if r.Accounting.Pending != 0 || r.Accounting.Retained != 0 || r.Accounting.DiskBytes != 0 {
		return r, ErrRecovery
	}
	r.StagePresent, e = s.exists(r.Stage)
	if e != nil {
		return r, e
	}
	r.DestinationPresent, e = s.exists(r.Destination)
	return r, e
}
func (s *RecoverySession) Status() (RecoveryStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status()
}

// PublishSynthetic records a durable association before starting the existing
// isolated publish flow. A leftover receipt blocks any new operation.
func (s *RecoverySession) PublishSynthetic(ctx context.Context, id resource.JournalID, charge uint64, dest string, r io.Reader, hh [32]byte, wire Limits, lim LogicalLimits, open OpenFrame, decode DecodeChunk) (PublicationResult, error) {
	return s.publish(ctx, id, charge, dest, r, hh, wire, lim, open, decode, publicationOps{nativeRenameExclusive, (*os.File).Sync})
}
func (s *RecoverySession) publish(ctx context.Context, id resource.JournalID, charge uint64, dest string, r io.Reader, hh [32]byte, wire Limits, lim LogicalLimits, open OpenFrame, decode DecodeChunk, ops publicationOps) (PublicationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero PublicationResult
	if s.stagePrefix != ".eva-monolith-" || ctx == nil || charge < lim.TotalBytes {
		return zero, ErrRecovery
	}
	if e := ctx.Err(); e != nil {
		return zero, e
	}
	i := recoveryIntent{id, charge, dest}
	if !i.valid() {
		return zero, ErrRecovery
	}
	st, e := s.status()
	if e != nil || st.IntentPresent {
		return zero, errors.Join(ErrRecovery, e)
	}
	state, _, e := s.j.Operation(id)
	if e != nil || state != resource.OperationAbsent {
		return zero, ErrRecovery
	}
	for _, name := range []string{s.stagePrefix + hex.EncodeToString(i.ID[:]), i.Destination} {
		exists, e := s.exists(name)
		if e != nil || exists {
			return zero, ErrRecovery
		}
	}
	if e = s.writeIntent(i); e != nil {
		zero.Retained = true
		return zero, errors.Join(ErrRecovery, e)
	}
	res, e := NewDiskLab(s.j).publishNamed(ctx, id, charge, s.parent, dest, r, hh, wire, lim, open, decode, ops, i.stage(), func(stage *diskStage) error {
		fp, e := fingerprintEntries(stage.entries)
		if e != nil {
			return e
		}
		return s.prepare(i, fp)
	})
	// Never discard association after uncertain publication or accounting.
	if res.Retained {
		return res, errors.Join(e, ErrRecovery)
	}
	st, se := s.status()
	if se != nil || (res.Published && !st.Prepared) || st.StagePresent || st.State == resource.OperationPending || st.State == resource.OperationRetained || (res.Published != st.DestinationPresent) {
		res.Retained = true
		res.Summary = Summary{}
		return res, errors.Join(e, se, ErrRecovery)
	}
	if se = s.syncParent(); se == nil {
		se = s.root.Remove(s.receipt)
	}
	if se == nil {
		se = s.syncParent()
	}
	if se != nil {
		res.Retained = true
		res.Summary = Summary{}
	}
	return res, errors.Join(e, se)
}

// ReconcileAbsent is an explicit trusted-owner operation, not automatic
// recovery. The caller must independently verify that no published or scratch
// tree survives elsewhere. Existing stage/destination (even a symlink) blocks
// clearing. No content is deleted. A failure retains the receipt if possible.
func (s *RecoverySession) ReconcileAbsent(id resource.JournalID, ownerVerified bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ownerVerified {
		return ErrRecovery
	}
	st, e := s.status()
	if e != nil || !st.IntentPresent || st.ID != id || st.StagePresent || st.DestinationPresent {
		return errors.Join(ErrRecovery, e)
	}
	return s.clearAccounting(st)
}

func (s *RecoverySession) clearAccounting(st RecoveryStatus) error {
	id := st.ID
	if e := s.syncParent(); e != nil {
		return e
	}
	var e error
	if st.State == resource.OperationPending {
		if e = s.j.Finish(id, false); e != nil {
			return e
		}
		st.State = resource.OperationRetained
	}
	if st.State == resource.OperationRetained {
		if e = s.j.Reconcile(id); e != nil {
			return e
		}
	}
	if e = s.root.Remove(s.receipt); e != nil {
		return e
	}
	return s.syncParent()
}

// Local record MAC: distinct version and domain, exact workspace binding, and
// the authenticated intent included in the prepared record. No legacy fallback.
func (s *RecoverySession) receiptMAC(body, prior []byte) []byte {
	h := hmac.New(sha256.New, s.receiptKey[:])
	h.Write([]byte("EVA-GUARDIAN-LOCAL-MAC-1\x00"))
	var n [8]byte
	for _, v := range [][]byte{[]byte(s.parent), prior, body} {
		binary.BigEndian.PutUint64(n[:], uint64(len(v)))
		h.Write(n[:])
		h.Write(v)
	}
	return h.Sum(nil)
}
func (s *RecoverySession) sealReceipt(legacy []byte, magic string, prior []byte) []byte {
	b := append([]byte(nil), legacy...)
	copy(b, magic)
	copy(b[len(b)-32:], s.receiptMAC(b[:len(b)-32], prior))
	return b
}
func (s *RecoverySession) intentRecord(i recoveryIntent) []byte {
	b := i.encode()
	if s.receiptKey != ([32]byte{}) {
		return s.sealReceipt(b, "GVR2", nil)
	}
	return b
}
func (s *RecoverySession) unsealReceipt(b []byte, magic, legacy string, prior []byte) ([]byte, error) {
	if len(b) < 36 || string(b[:4]) != magic || !hmac.Equal(b[len(b)-32:], s.receiptMAC(b[:len(b)-32], prior)) {
		return nil, ErrRecovery
	}
	out := append([]byte(nil), b...)
	copy(out, legacy)
	if legacy == "GVR1" {
		h := sha256.Sum256(out[:len(out)-32])
		copy(out[len(out)-32:], h[:])
	} else {
		intent, e := s.unsealReceipt(prior, "GVR2", "GVR1", nil)
		if e != nil {
			return nil, e
		}
		h := sha256.New()
		h.Write(intent)
		h.Write(out[:len(out)-32])
		copy(out[len(out)-32:], h.Sum(nil))
	}
	return out, nil
}
