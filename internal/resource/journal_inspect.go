package resource

import (
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/fsidentity"
	"io"
	"os"
	"path/filepath"
)

// InspectLifecycleJournal reads existing VJ01 accounting without opening for
// write, creating files, or reconciling records. A snapshot is advisory only:
// the caller still needs exclusive ownership and independent cleanup evidence.
// This assumes a stable private directory, not a hostile filesystem.
func InspectLifecycleJournal(path string) (JournalSnapshot, error) {
	var zero JournalSnapshot
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return zero, ErrJournal
	}
	before, err := fsidentity.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > journalMaxBytes || before.Size()%journalRecordBytes != 0 {
		return zero, ErrJournal
	}
	f, err := os.Open(path)
	if err != nil {
		return zero, ErrJournal
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() || !opened.ModTime().Equal(before.ModTime()) {
		return zero, ErrJournal
	}
	j := &LifecycleJournal{f: f, entries: make(map[JournalID]journalEntry)}
	var rec [journalRecordBytes]byte
	for offset := int64(0); offset < opened.Size(); offset += journalRecordBytes {
		if _, err := io.ReadFull(f, rec[:]); err != nil {
			return zero, ErrJournal
		}
		kind, id, charge, ok := decodeJournalRecord(rec)
		if !ok || !j.valid(kind, id, charge) {
			return zero, ErrJournal
		}
		j.apply(kind, id, charge)
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return zero, ErrJournal
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(opened, after) || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		return zero, ErrJournal
	}
	named, err := fsidentity.Lstat(path)
	if err != nil || !named.Mode().IsRegular() || !os.SameFile(after, named) || named.Size() != after.Size() || !named.ModTime().Equal(after.ModTime()) {
		return zero, ErrJournal
	}
	return j.Snapshot()
}
