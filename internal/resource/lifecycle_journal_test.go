package resource

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestLifecycleJournal(t *testing.T) {
	for _, name := range []string{"reopen-pending", "reopen-retained", "clean", "reconcile", "invalid-transition", "overflow", "truncated", "corrupt", "duplicate-record", "concurrent", "closed", "invalid-path", "record-limit"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "journal")
			j, err := OpenLifecycleJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if j != nil {
					_ = j.Close()
				}
			}()
			a, b := JournalID{1}, JournalID{2}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			reject := func(err error) {
				t.Helper()
				if err == nil {
					t.Fatal("unexpected success")
				}
			}
			snap := func(want JournalSnapshot) {
				t.Helper()
				got, err := j.Snapshot()
				if err != nil || got != want {
					t.Fatal(got, want, err)
				}
			}
			reopen := func() { t.Helper(); must(j.Close()); j, err = OpenLifecycleJournal(path); must(err) }
			switch name {
			case "reopen-pending":
				must(j.Begin(a, 64))
				reopen()
				snap(JournalSnapshot{Pending: 1, DiskBytes: 64, Records: 1})
			case "reopen-retained":
				must(j.Begin(a, 64))
				must(j.Finish(a, false))
				reopen()
				snap(JournalSnapshot{Retained: 1, DiskBytes: 64, Records: 2})
			case "clean":
				must(j.Begin(a, 64))
				must(j.Finish(a, true))
				reopen()
				snap(JournalSnapshot{Records: 2})
			case "reconcile":
				must(j.Begin(a, 64))
				must(j.Finish(a, false))
				reopen()
				must(j.Reconcile(a))
				reopen()
				snap(JournalSnapshot{Records: 3})
				reject(j.Begin(a, 1))
			case "invalid-transition":
				reject(j.Begin(JournalID{}, 1))
				reject(j.Begin(a, 0))
				reject(j.Finish(a, true))
				must(j.Begin(a, 64))
				reject(j.Begin(a, 1))
				reject(j.Reconcile(a))
				must(j.Finish(a, true))
				reject(j.Finish(a, false))
				reject(j.Reconcile(a))
				snap(JournalSnapshot{Records: 2})
			case "overflow":
				must(j.Begin(a, ^uint64(0)))
				reject(j.Begin(b, 1))
				snap(JournalSnapshot{Pending: 1, DiskBytes: ^uint64(0), Records: 1})
			case "truncated", "corrupt", "duplicate-record":
				must(j.Begin(a, 64))
				must(j.Close())
				j = nil
				raw, err := os.ReadFile(path)
				must(err)
				switch name {
				case "truncated":
					raw = raw[:len(raw)-1]
				case "corrupt":
					raw[7] ^= 1
				case "duplicate-record":
					raw = append(raw, raw...)
				}
				must(os.WriteFile(path, raw, 0600))
				bad, err := OpenLifecycleJournal(path)
				if bad != nil {
					_ = bad.Close()
					t.Fatal("accepted invalid record")
				}
				reject(err)
				after, err := os.ReadFile(path)
				must(err)
				if string(after) != string(raw) {
					t.Fatal("journal modified")
				}
			case "concurrent":
				var wg sync.WaitGroup
				for i := 1; i <= 16; i++ {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						if err := j.Begin(JournalID{byte(i)}, 4); err != nil {
							t.Error(err)
						}
					}(i)
				}
				wg.Wait()
				reopen()
				snap(JournalSnapshot{Pending: 16, DiskBytes: 64, Records: 16})
			case "closed":
				must(j.Close())
				reject(j.Begin(a, 64))
				_, err := j.Snapshot()
				reject(err)
			case "invalid-path":
				bad, err := OpenLifecycleJournal("relative")
				if bad != nil {
					_ = bad.Close()
					t.Fatal("accepted relative")
				}
				reject(err)
			case "record-limit":
				must(j.Close())
				j = nil
				var raw []byte
				for i := 1; i <= journalMaxRecords/3; i++ {
					id := JournalID{byte(i), byte(i >> 8)}
					r := encodeJournalRecord(journalBegin, id, 1)
					raw = append(raw, r[:]...)
				}
				must(os.WriteFile(path, raw, 0600))
				j, err = OpenLifecycleJournal(path)
				must(err)
				snap(JournalSnapshot{Pending: journalMaxRecords / 3, DiskBytes: journalMaxRecords / 3, Records: journalMaxRecords / 3})
				reject(j.Begin(JournalID{1, 1, 1}, 1))
				must(j.Finish(a, false))
				must(j.Reconcile(a))
			}
		})
	}
}

// A child exits without closing its journal or running deferred cleanup.
func TestJournalAbruptExit(t *testing.T) {
	if path := os.Getenv("VAULT_JOURNAL_TEST_CHILD"); path != "" {
		j, err := OpenLifecycleJournal(path)
		if err != nil || j.Begin(JournalID{1}, 64) != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	path := filepath.Join(t.TempDir(), "journal")
	cmd := exec.Command(os.Args[0], "-test.run=^TestJournalAbruptExit$")
	cmd.Env = append(os.Environ(), "VAULT_JOURNAL_TEST_CHILD="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	j, err := OpenLifecycleJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	got, err := j.Snapshot()
	if err != nil || got != (JournalSnapshot{Pending: 1, DiskBytes: 64, Records: 1}) {
		t.Fatal(got, err)
	}
}
