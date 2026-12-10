package resource

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
)

var ErrJournal = errors.New("laboratory lifecycle journal rejected")

const journalRecordBytes = 61
const journalMaxRecords = 4096
const journalMaxBytes = journalRecordBytes * journalMaxRecords

type JournalID [16]byte

const (
	journalBegin  byte = 1
	journalClean  byte = 2
	journalRetain byte = 3
	journalClear  byte = 4
)

type journalEntry struct {
	charge uint64
	state  byte
}

// LifecycleJournal records declared staging charges for a single trusted owner.
// A pending intent is conservatively retained on reopening, even if no staging
// occurred. The journal stores no file paths, keys or credentials. Records are
// synced before success is reported. This is not a filesystem transaction,
// interprocess lock, tamper-proof ledger or guarantee of crash durability.
// The owner must use a stable private directory, exclude other writers, and
// independently establish cleanup before recording clean/reconciled outcomes.
type LifecycleJournal struct {
	mu       sync.Mutex
	f        *os.File
	entries  map[JournalID]journalEntry
	total    uint64
	records  int
	future   int
	poisoned bool
}

type JournalSnapshot struct {
	Pending, Retained int
	DiskBytes         uint64
	Records           int
}

// OpenLifecycleJournal opens an existing journal or creates a new private file.
// Incomplete, invalid or oversized records fail closed, without truncation.
// Single-owner access and directory durability remain external requirements.
func OpenLifecycleJournal(path string) (*LifecycleJournal, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrJournal
	}
	before, err := os.Lstat(path)
	var f *os.File
	if os.IsNotExist(err) {
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	} else if err == nil && before.Mode().IsRegular() {
		f, err = os.OpenFile(path, os.O_RDWR, 0600)
	} else {
		return nil, ErrJournal
	}
	if err != nil {
		return nil, ErrJournal
	}
	fail := func() (*LifecycleJournal, error) { _ = f.Close(); return nil, ErrJournal }
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > journalMaxBytes || info.Size()%journalRecordBytes != 0 || (before != nil && !os.SameFile(before, info)) {
		return fail()
	}
	current, err := os.Lstat(path)
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(info, current) {
		return fail()
	}
	j := &LifecycleJournal{f: f, entries: make(map[JournalID]journalEntry)}
	var rec [journalRecordBytes]byte
	for offset := int64(0); offset < info.Size(); offset += journalRecordBytes {
		if _, err := io.ReadFull(f, rec[:]); err != nil {
			return fail()
		}
		kind, id, charge, ok := decodeJournalRecord(rec)
		if !ok || !j.valid(kind, id, charge) {
			return fail()
		}
		j.apply(kind, id, charge)
	}
	after, err := f.Stat()
	if err != nil || after.Size() != info.Size() {
		return fail()
	}
	return j, nil
}
func encodeJournalRecord(kind byte, id JournalID, charge uint64) (r [journalRecordBytes]byte) {
	copy(r[:4], "VJ01")
	r[4] = kind
	copy(r[5:21], id[:])
	binary.BigEndian.PutUint64(r[21:29], charge)
	sum := sha256.Sum256(r[:29])
	copy(r[29:], sum[:])
	return
}
func decodeJournalRecord(r [journalRecordBytes]byte) (byte, JournalID, uint64, bool) {
	var id JournalID
	copy(id[:], r[5:21])
	sum := sha256.Sum256(r[:29])
	var got [32]byte
	copy(got[:], r[29:])
	return r[4], id, binary.BigEndian.Uint64(r[21:29]), string(r[:4]) == "VJ01" && sum == got
}
func (j *LifecycleJournal) valid(kind byte, id JournalID, charge uint64) bool {
	if id == (JournalID{}) || j.records >= journalMaxRecords {
		return false
	}
	e, exists := j.entries[id]
	switch kind {
	case journalBegin:
		return !exists && charge > 0 && charge <= ^uint64(0)-j.total && j.records+j.future+3 <= journalMaxRecords
	case journalClean, journalRetain:
		return exists && e.state == journalBegin && charge == 0
	case journalClear:
		return exists && e.state == journalRetain && charge == 0
	}
	return false
}
func (j *LifecycleJournal) apply(kind byte, id JournalID, charge uint64) {
	e := j.entries[id]
	switch kind {
	case journalBegin:
		e = journalEntry{charge: charge, state: kind}
		j.total += charge
		j.future += 2
	case journalClean, journalClear:
		if kind == journalClean {
			j.future -= 2
		} else {
			j.future--
		}
		j.total -= e.charge
		e.state = kind
	case journalRetain:
		j.future--
		e.state = kind
	}
	j.entries[id] = e
	j.records++
}
func (j *LifecycleJournal) append(kind byte, id JournalID, charge uint64) error {
	if j == nil {
		return ErrJournal
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil || j.poisoned || !j.valid(kind, id, charge) {
		return ErrJournal
	}
	r := encodeJournalRecord(kind, id, charge)
	n, err := j.f.Write(r[:])
	if err != nil || n != len(r) || j.f.Sync() != nil {
		j.poisoned = true
		return ErrJournal
	}
	j.apply(kind, id, charge)
	return nil
}

// Begin records an intent before any staging. Never reuse an operation ID.
// Admission reserves two future record slots for finish and reconciliation.
func (j *LifecycleJournal) Begin(id JournalID, charge uint64) error {
	return j.append(journalBegin, id, charge)
}

// Finish retains the full declared charge unless trusted cleanup evidence exists.
func (j *LifecycleJournal) Finish(id JournalID, clean bool) error {
	kind := journalRetain
	if clean {
		kind = journalClean
	}
	return j.append(kind, id, 0)
}

// Reconcile changes accounting only, after independently established cleanup.
func (j *LifecycleJournal) Reconcile(id JournalID) error { return j.append(journalClear, id, 0) }
func (j *LifecycleJournal) Snapshot() (JournalSnapshot, error) {
	if j == nil {
		return JournalSnapshot{}, ErrJournal
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil || j.poisoned {
		return JournalSnapshot{}, ErrJournal
	}
	s := JournalSnapshot{DiskBytes: j.total, Records: j.records}
	for _, e := range j.entries {
		switch e.state {
		case journalBegin:
			s.Pending++
		case journalRetain:
			s.Retained++
		}
	}
	return s, nil
}
func (j *LifecycleJournal) Close() error {
	if j == nil {
		return ErrJournal
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return ErrJournal
	}
	err := j.f.Close()
	j.f = nil
	return err
}

// OperationState is an advisory accounting observation, not cleanup authority.
// A missing ID is distinct from a completed ID; IDs cannot be reused.
// The second return value is the original declared charge, including completed IDs.
type OperationState uint8

const (
	OperationAbsent OperationState = iota
	OperationPending
	OperationRetained
	OperationCompleted
)

func (j *LifecycleJournal) Operation(id JournalID) (OperationState, uint64, error) {
	if j == nil || id == (JournalID{}) {
		return OperationAbsent, 0, ErrJournal
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil || j.poisoned {
		return OperationAbsent, 0, ErrJournal
	}
	e, ok := j.entries[id]
	if !ok {
		return OperationAbsent, 0, nil
	}
	switch e.state {
	case journalBegin:
		return OperationPending, e.charge, nil
	case journalRetain:
		return OperationRetained, e.charge, nil
	case journalClean, journalClear:
		return OperationCompleted, e.charge, nil
	}
	return OperationAbsent, 0, ErrJournal
}
