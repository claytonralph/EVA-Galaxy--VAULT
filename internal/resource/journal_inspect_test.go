package resource

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectLifecycleJournalReadOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal")
	if _, err := InspectLifecycleJournal(p); err == nil {
		t.Fatal("absent journal accepted")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("inspection created file")
	}
	j, err := OpenLifecycleJournal(p)
	if err != nil {
		t.Fatal(err)
	}
	var a, b JournalID
	a[0] = 1
	b[0] = 2
	if err := j.Begin(a, 100); err != nil {
		t.Fatal(err)
	}
	if err := j.Begin(b, 200); err != nil {
		t.Fatal(err)
	}
	if err := j.Finish(b, false); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s, err := InspectLifecycleJournal(p)
	if err != nil || s.Pending != 1 || s.Retained != 1 || s.DiskBytes != 300 || s.Records != 3 {
		t.Fatal(s, err)
	}
	after, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("journal changed")
	}
	if err := os.WriteFile(p, append(before, 0), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectLifecycleJournal(p); err == nil {
		t.Fatal("torn journal accepted")
	}
	bad := bytes.Clone(before)
	bad[30] ^= 1
	if err := os.WriteFile(p, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectLifecycleJournal(p); err == nil {
		t.Fatal("corruption accepted")
	}
}
func TestInspectLifecycleJournalRejectsNonRegular(t *testing.T) {
	p := t.TempDir()
	if _, err := InspectLifecycleJournal(p); err == nil {
		t.Fatal("directory accepted")
	}
}
