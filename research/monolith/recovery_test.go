package monolith

import (
	"bytes"
	"context"
	"errors"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func recoveryFixture(t *testing.T) (string, *RecoverySession) {
	t.Helper()
	if !nativePublishSupported {
		t.Skip("full publication remains gated")
	}
	p := t.TempDir()
	s, e := OpenRecoverySession(p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return p, s
}
func TestRecoveryReceiptCodec(t *testing.T) {
	i := recoveryIntent{resource.JournalID{1}, 100, "資料"}
	b := i.encode()
	got, e := decodeIntent(b)
	if e != nil || got != i {
		t.Fatal(got, e)
	}
	for n := 0; n < len(b); n++ {
		if _, e = decodeIntent(b[:n]); e == nil {
			t.Fatal(n)
		}
	}
	for n := range b {
		c := bytes.Clone(b)
		c[n] ^= 1
		if _, e = decodeIntent(c); e == nil {
			t.Fatal(n)
		}
	}
	for _, p := range []string{"../escape", ".eva-transaction", "a/b", "CON", ""} {
		i.Destination = p
		if _, e = decodeIntent(i.encode()); e == nil {
			t.Fatal(p)
		}
	}
}
func TestRecoveryNormal(t *testing.T) {
	p, s := recoveryFixture(t)
	b, w, o := logicalFixture(t, logicalHH, diskRecords())
	res, e := s.PublishSynthetic(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, "restored", bytes.NewReader(b), logicalHH, w, labLimits, o, nil)
	if e != nil || !res.Published || res.Retained {
		t.Fatal(res, e)
	}
	st, e := s.Status()
	if e != nil || st.IntentPresent || st.Accounting.DiskBytes != 0 {
		t.Fatal(st, e)
	}
	if _, e = os.Stat(filepath.Join(p, "restored", "資料", "Über.txt")); e != nil {
		t.Fatal(e)
	}
	if _, e = s.PublishSynthetic(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, "other", bytes.NewReader(b), logicalHH, w, labLimits, o, nil); e == nil {
		t.Fatal("reused ID")
	}
	b[len(b)-1] ^= 1
	res, e = s.PublishSynthetic(context.Background(), resource.JournalID{2}, labLimits.TotalBytes, "bad", bytes.NewReader(b), logicalHH, w, labLimits, o, nil)
	if e == nil || res.Published || res.Retained {
		t.Fatal(res, e)
	}
	st, e = s.Status()
	if e != nil || st.IntentPresent || st.Accounting.DiskBytes != 0 {
		t.Fatal(st, e)
	}
}
func TestRecoveryLock(t *testing.T) {
	p, s := recoveryFixture(t)
	other, e := OpenRecoverySession(p)
	if other != nil {
		other.Close()
		t.Fatal("second session admitted")
	}
	if !errors.Is(e, resource.ErrAdmission) {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryLockChild$")
	cmd.Env = append(os.Environ(), "EVA_RECOVERY_LOCK_PARENT="+p)
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatal(e, string(out))
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	other, e = OpenRecoverySession(p)
	if e != nil {
		t.Fatal(e)
	}
	other.Close()
}
func TestRecoveryLockChild(t *testing.T) {
	p := os.Getenv("EVA_RECOVERY_LOCK_PARENT")
	if p == "" {
		return
	}
	s, e := OpenRecoverySession(p)
	if s != nil {
		s.Close()
		t.Fatal("admitted concurrent process")
	}
	if !errors.Is(e, resource.ErrAdmission) {
		t.Fatal(e)
	}
}
func TestRecoveryExplicitReconcile(t *testing.T) {
	p, s := recoveryFixture(t)
	i := recoveryIntent{resource.JournalID{1}, 100, "restored"}
	if e := s.writeIntent(i); e != nil {
		t.Fatal(e)
	}
	if e := s.j.Begin(i.ID, i.Charge); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(p, i.stage()), 0700); e != nil {
		t.Fatal(e)
	}
	st, e := s.Status()
	if e != nil || !st.StagePresent || st.State != resource.OperationPending || st.Charge != 100 {
		t.Fatal(st, e)
	}
	if e = s.ReconcileAbsent(i.ID, true); e == nil {
		t.Fatal("cleared existing stage")
	}
	if e = os.Remove(filepath.Join(p, i.stage())); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(p, i.Destination), 0700); e != nil {
		t.Fatal(e)
	}
	if e = s.ReconcileAbsent(i.ID, true); e == nil {
		t.Fatal("cleared existing destination")
	}
	if e = os.Remove(filepath.Join(p, i.Destination)); e != nil {
		t.Fatal(e)
	}
	if e = s.ReconcileAbsent(i.ID, false); e == nil {
		t.Fatal("cleared without confirmation")
	}
	if e = s.ReconcileAbsent(resource.JournalID{2}, true); e == nil {
		t.Fatal("cleared wrong ID")
	}
	if e = s.ReconcileAbsent(i.ID, true); e != nil {
		t.Fatal(e)
	}
	st, e = s.Status()
	if e != nil || st.IntentPresent || st.Accounting.DiskBytes != 0 || st.Accounting.Pending != 0 || st.Accounting.Retained != 0 {
		t.Fatal(st, e)
	}
	state, _, e := s.j.Operation(i.ID)
	if e != nil || state != resource.OperationCompleted {
		t.Fatal(state, e)
	}
}
func TestRecoveryCorruptAndUnassociated(t *testing.T) {
	for _, kind := range []string{"corrupt", "unassociated", "mismatch"} {
		t.Run(kind, func(t *testing.T) {
			p, s := recoveryFixture(t)
			i := recoveryIntent{resource.JournalID{1}, 100, "restored"}
			switch kind {
			case "corrupt":
				if e := os.WriteFile(filepath.Join(p, receiptName), []byte("broken"), 0600); e != nil {
					t.Fatal(e)
				}
			case "unassociated":
				if e := s.j.Begin(i.ID, i.Charge); e != nil {
					t.Fatal(e)
				}
			case "mismatch":
				if e := s.writeIntent(i); e != nil {
					t.Fatal(e)
				}
				if e := s.j.Begin(i.ID, i.Charge+1); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := s.Status(); e == nil {
				t.Fatal("accepted inconsistent state")
			}
			if e := s.ReconcileAbsent(i.ID, true); e == nil {
				t.Fatal("cleared inconsistent state")
			}
		})
	}
}
func TestRecoveryInterrupted(t *testing.T) {
	if !nativePublishSupported {
		t.Skip("full publication remains gated")
	}
	if mode := os.Getenv("EVA_RECOVERY_CHILD"); mode != "" {
		p := os.Getenv("EVA_RECOVERY_PARENT")
		s, e := OpenRecoverySession(p)
		if e != nil {
			t.Fatal(e)
		}
		b, w, o := logicalFixture(t, logicalHH, diskRecords())
		ops := publicationOps{func(f *os.File, a, b string) error {
			if mode == "after" {
				if e := nativeRenameExclusive(f, a, b); e != nil {
					return e
				}
			}
			if e := os.WriteFile(filepath.Join(p, "ready"), []byte("ready"), 0600); e != nil {
				return e
			}
			for {
				time.Sleep(time.Second)
			}
		}, (*os.File).Sync}
		_, e = s.publish(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, "restored", bytes.NewReader(b), logicalHH, w, labLimits, o, nil, ops)
		t.Fatal("child returned", e)
		return
	}
	for _, mode := range []string{"before", "after"} {
		t.Run(mode, func(t *testing.T) {
			p := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryInterrupted$")
			cmd.Env = append(os.Environ(), "EVA_RECOVERY_CHILD="+mode, "EVA_RECOVERY_PARENT="+p)
			var log bytes.Buffer
			cmd.Stdout = &log
			cmd.Stderr = &log
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			deadline := time.Now().Add(10 * time.Second)
			for {
				if _, e := os.Stat(filepath.Join(p, "ready")); e == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("child not ready")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if e := cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			if e := cmd.Wait(); e == nil {
				t.Fatal("child not killed")
			}
			s, e := OpenRecoverySession(p)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			st, e := s.Status()
			if e != nil || !st.IntentPresent || st.State != resource.OperationPending || st.Charge != labLimits.TotalBytes || st.StagePresent != (mode == "before") || st.DestinationPresent != (mode == "after") {
				t.Fatal(st, e, log.String())
			}
			if e = s.ReconcileAbsent(st.ID, true); e == nil {
				t.Fatal("cleared existing output")
			}
			if mode == "after" {
				data, e := os.ReadFile(filepath.Join(p, st.Destination, "資料", "Über.txt"))
				if e != nil || string(data) != "synthetic disk data" {
					t.Fatal(e)
				}
			}
			b, w, o := logicalFixture(t, logicalHH, diskRecords())
			if _, e = s.PublishSynthetic(context.Background(), resource.JournalID{2}, labLimits.TotalBytes, "second", bytes.NewReader(b), logicalHH, w, labLimits, o, nil); e == nil {
				t.Fatal("admitted unresolved operation")
			}
			if !st.Prepared || st.Fingerprint.Entries != 3 || st.Fingerprint.Bytes != 19 {
				t.Fatal(st)
			}
			t.Logf("after forced stop: state=%d stage=%t destination=%t charge=%d", st.State, st.StagePresent, st.DestinationPresent, st.Charge)
			if mode == "after" {
				if e = s.ReconcilePublished(context.Background(), st.ID, true); e != nil {
					t.Fatal(e)
				}
				clean, e := s.Status()
				if e != nil || clean.IntentPresent || clean.Accounting.DiskBytes != 0 {
					t.Fatal(clean, e)
				}
				if _, e = os.Stat(filepath.Join(p, "restored", "資料", "Über.txt")); e != nil {
					t.Fatal(e)
				}
			} else if e = s.ReconcilePublished(context.Background(), st.ID, true); e == nil {
				t.Fatal("reconciled before publication")
			}
		})
	}
}

func TestRecoveryPublishedReconcile(t *testing.T) {
	for _, kind := range []string{"valid", "same size tamper", "extra", "missing", "symlink", "cancel", "no confirmation", "wrong ID", "receipt corrupt"} {
		t.Run(kind, func(t *testing.T) {
			p, s := recoveryFixture(t)
			b, w, o := logicalFixture(t, logicalHH, diskRecords())
			renamed := false
			ops := publicationOps{func(f *os.File, a, b string) error { e := nativeRenameExclusive(f, a, b); renamed = e == nil; return e }, func(f *os.File) error {
				if renamed {
					return errors.New("synthetic post-rename sync failure")
				}
				return f.Sync()
			}}
			res, e := s.publish(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, "restored", bytes.NewReader(b), logicalHH, w, labLimits, o, nil, ops)
			if e == nil || !res.Published || !res.Retained {
				t.Fatal(res, e)
			}
			st, e := s.Status()
			if e != nil || !st.Prepared || st.State != resource.OperationRetained {
				t.Fatal(st, e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			id := st.ID
			confirmed := true
			path := filepath.Join(p, "restored", "資料", "Über.txt")
			switch kind {
			case "same size tamper":
				e = os.WriteFile(path, bytes.Repeat([]byte("x"), 19), 0600)
			case "extra":
				e = os.WriteFile(filepath.Join(p, "restored", "extra"), nil, 0600)
			case "missing":
				e = os.Remove(path)
			case "symlink":
				e = os.Remove(path)
				if e == nil {
					e = os.Symlink("missing", path)
				}
			case "cancel":
				cancel()
			case "no confirmation":
				confirmed = false
			case "wrong ID":
				id = resource.JournalID{2}
			case "receipt corrupt":
				var r []byte
				r, e = os.ReadFile(filepath.Join(p, receiptName))
				if e == nil {
					r[len(r)-1] ^= 1
					e = os.WriteFile(filepath.Join(p, receiptName), r, 0600)
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			e = s.ReconcilePublished(ctx, id, confirmed)
			if kind == "valid" {
				if e != nil {
					t.Fatal(e)
				}
				st, e = s.Status()
				if e != nil || st.IntentPresent || st.Accounting.DiskBytes != 0 {
					t.Fatal(st, e)
				}
			} else {
				if e == nil {
					t.Fatal("accepted invalid recovered tree")
				}
				snap, e := s.j.Snapshot()
				if e != nil || snap.Retained != 1 || snap.DiskBytes != labLimits.TotalBytes {
					t.Fatal(snap, e)
				}
			}
			if _, e = os.Stat(filepath.Join(p, "restored")); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestRecoveryMissingJournal(t *testing.T) {
	p, s := recoveryFixture(t)
	i := recoveryIntent{resource.JournalID{1}, 100, "restored"}
	if e := s.writeIntent(i); e != nil {
		t.Fatal(e)
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(p, journalName)); e != nil {
		t.Fatal(e)
	}
	other, e := OpenRecoverySession(p)
	if other != nil {
		other.Close()
		t.Fatal("recreated missing journal")
	}
	if e == nil {
		t.Fatal("accepted missing journal")
	}
	if _, e = os.Stat(filepath.Join(p, journalName)); !os.IsNotExist(e) {
		t.Fatal(e)
	}
}
func TestRecoveryLockPrimitive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lock")
	f, e := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = acquireRecoveryLock(f); e != nil {
		if errors.Is(e, ErrPublishUnsupported) {
			t.Skip("no native lock")
		}
		t.Fatal(e)
	}
	g, e := os.OpenFile(p, os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if e = acquireRecoveryLock(g); e == nil {
		t.Fatal("second handle admitted")
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if e = acquireRecoveryLock(g); e != nil {
		t.Fatal(e)
	}
}

func TestRecoveryPreparedWithoutAccounting(t *testing.T) {
	_, s := recoveryFixture(t)
	i := recoveryIntent{resource.JournalID{1}, 100, "restored"}
	if e := s.writeIntent(i); e != nil {
		t.Fatal(e)
	}
	if e := s.prepare(i, TreeFingerprint{Digest: [32]byte{1}}); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Status(); e == nil {
		t.Fatal("accepted prepared receipt without known journal operation")
	}
	if e := s.ReconcileAbsent(i.ID, true); e == nil {
		t.Fatal("cleared prepared receipt without accounting")
	}
}
