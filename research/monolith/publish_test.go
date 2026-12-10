package monolith

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestPublishSynthetic(t *testing.T) {
	p, j, lab := diskLabFixture(t)
	b, w, o := logicalFixture(t, logicalHH, diskRecords())
	res, e := lab.PublishSynthetic(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, p, "restored", bytes.NewReader(b), logicalHH, w, labLimits, o, nil)
	if !nativePublishSupported {
		if !errors.Is(e, ErrPublishUnsupported) || res != (PublicationResult{}) {
			t.Fatal(res, e)
		}
		assertClean(t, p, j)
		return
	}
	if e != nil || !res.Published || !res.DirectorySynced || res.Retained || res.Summary != (Summary{3, 2, 19}) || res.Destination != filepath.Join(p, "restored") {
		t.Fatal(res, e)
	}
	got, e := os.ReadFile(filepath.Join(res.Destination, "資料", "Über.txt"))
	if e != nil || string(got) != "synthetic disk data" {
		t.Fatal(string(got), e)
	}
	empty, e := os.ReadFile(filepath.Join(res.Destination, "empty"))
	if e != nil || len(empty) != 0 {
		t.Fatal(empty, e)
	}
	snap, e := j.Snapshot()
	if e != nil || snap.DiskBytes != 0 || snap.Pending != 0 || snap.Retained != 0 {
		t.Fatal(snap, e)
	}
	ls, e := os.ReadDir(p)
	if e != nil || len(ls) != 2 {
		t.Fatal(ls, e)
	}
}
func TestPublishNoOverwrite(t *testing.T) {
	if !nativePublishSupported {
		t.Skip("no native publication")
	}
	for _, kind := range []string{"file", "empty directory", "directory", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			p, j, lab := diskLabFixture(t)
			dest := filepath.Join(p, "restored")
			var e error
			switch kind {
			case "file":
				e = os.WriteFile(dest, []byte("keep"), 0600)
			case "empty directory":
				e = os.Mkdir(dest, 0700)
			case "directory":
				e = os.Mkdir(dest, 0700)
				if e == nil {
					e = os.WriteFile(filepath.Join(dest, "keep"), []byte("keep"), 0600)
				}
			case "symlink":
				e = os.Symlink("missing", dest)
			}
			if e != nil {
				t.Fatal(e)
			}
			before, e := os.Lstat(dest)
			if e != nil {
				t.Fatal(e)
			}
			b, w, o := logicalFixture(t, logicalHH, diskRecords())
			res, e := lab.PublishSynthetic(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, p, "restored", bytes.NewReader(b), logicalHH, w, labLimits, o, nil)
			if e == nil || res.Published || res.Retained {
				t.Fatal(res, e)
			}
			after, e := os.Lstat(dest)
			if e != nil || !os.SameFile(before, after) {
				t.Fatal(after, e)
			}
			if kind == "file" || kind == "directory" {
				file := dest
				if kind == "directory" {
					file = filepath.Join(dest, "keep")
				}
				got, e := os.ReadFile(file)
				if e != nil || string(got) != "keep" {
					t.Fatal(got, e)
				}
			}
			snap, e := j.Snapshot()
			if e != nil || snap.DiskBytes != 0 {
				t.Fatal(snap, e)
			}
			ls, e := os.ReadDir(p)
			if e != nil || len(ls) != 2 {
				t.Fatal(ls, e)
			}
		})
	}
}
func TestPublishPreCommitFailures(t *testing.T) {
	if !nativePublishSupported {
		t.Skip("no native publication")
	}
	for _, kind := range []string{"tamper", "trailing", "cancel", "sync", "rename"} {
		t.Run(kind, func(t *testing.T) {
			p, j, lab := diskLabFixture(t)
			b, w, o := logicalFixture(t, logicalHH, diskRecords())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ops := publicationOps{nativeRenameExclusive, (*os.File).Sync}
			injected := errors.New("injected failure")
			switch kind {
			case "tamper":
				b[len(b)-1] ^= 1
			case "trailing":
				b = append(b, 0)
			case "cancel":
				ops.sync = func(f *os.File) error { cancel(); return f.Sync() }
			case "sync":
				ops.sync = func(*os.File) error { return injected }
			case "rename":
				ops.rename = func(*os.File, string, string) error { return injected }
			}
			res, e := lab.publish(ctx, resource.JournalID{1}, labLimits.TotalBytes, p, "restored", bytes.NewReader(b), logicalHH, w, labLimits, o, nil, ops)
			if e == nil || res.Published || res.Retained || res.Summary != (Summary{}) {
				t.Fatal(res, e)
			}
			if kind == "cancel" && !errors.Is(e, context.Canceled) {
				t.Fatal(e)
			}
			if (kind == "sync" || kind == "rename") && !errors.Is(e, injected) {
				t.Fatal(e)
			}
			assertClean(t, p, j)
		})
	}
}
func TestPublishPostCommitOutcomes(t *testing.T) {
	if !nativePublishSupported {
		t.Skip("no native publication")
	}
	for _, kind := range []string{"late cancel", "sync failure", "journal failure"} {
		t.Run(kind, func(t *testing.T) {
			p, j, lab := diskLabFixture(t)
			b, w, o := logicalFixture(t, logicalHH, diskRecords())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			renamed := false
			injected := errors.New("post rename sync failure")
			ops := publicationOps{func(f *os.File, a, b string) error {
				e := nativeRenameExclusive(f, a, b)
				if e == nil {
					renamed = true
					if kind == "late cancel" {
						cancel()
					}
					if kind == "journal failure" {
						j.Close()
					}
				}
				return e
			}, func(f *os.File) error {
				if renamed && kind == "sync failure" {
					return injected
				}
				return f.Sync()
			}}
			res, e := lab.publish(ctx, resource.JournalID{1}, labLimits.TotalBytes, p, "restored", bytes.NewReader(b), logicalHH, w, labLimits, o, nil, ops)
			if !res.Published || res.Destination != filepath.Join(p, "restored") {
				t.Fatal(res, e)
			}
			if kind == "late cancel" {
				if e != nil || res.Retained || !res.DirectorySynced {
					t.Fatal(res, e)
				}
			} else {
				if e == nil || !res.Retained || res.Summary != (Summary{}) {
					t.Fatal(res, e)
				}
				if kind == "sync failure" && (res.DirectorySynced || !errors.Is(e, injected)) {
					t.Fatal(res, e)
				}
				if kind == "journal failure" && !res.DirectorySynced {
					t.Fatal(res, e)
				}
			}
			got, e := os.ReadFile(filepath.Join(res.Destination, "資料", "Über.txt"))
			if e != nil || string(got) != "synthetic disk data" {
				t.Fatal(got, e)
			}
			if kind == "journal failure" {
				j, e = resource.OpenLifecycleJournal(filepath.Join(p, "journal"))
				if e != nil {
					t.Fatal(e)
				}
				defer j.Close()
				lab = NewDiskLab(j)
			}
			snap, e := j.Snapshot()
			if e != nil {
				t.Fatal(e)
			}
			if kind == "late cancel" {
				if snap.DiskBytes != 0 {
					t.Fatal(snap)
				}
			} else {
				if snap.DiskBytes != labLimits.TotalBytes {
					t.Fatal(snap)
				}
				if _, e = lab.PublishSynthetic(context.Background(), resource.JournalID{2}, labLimits.TotalBytes, p, "second", bytes.NewReader(b), logicalHH, w, labLimits, o, nil); !errors.Is(e, resource.ErrJournal) {
					t.Fatal(e)
				}
			}
		})
	}
}
func TestPublishInvalidDestination(t *testing.T) {
	if !nativePublishSupported {
		t.Skip("no native publication")
	}
	p, j, lab := diskLabFixture(t)
	b, w, o := logicalFixture(t, logicalHH, diskRecords())
	for _, dest := range []string{"", "..", "a/b", "a\\b", ".eva-monolith-fake", "CON", "/absolute"} {
		if _, e := lab.PublishSynthetic(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, p, dest, bytes.NewReader(b), logicalHH, w, labLimits, o, nil); e == nil {
			t.Fatal(dest)
		}
	}
	assertClean(t, p, j)
}

func TestPublishInterrupted(t *testing.T) {
	if !nativePublishSupported {
		t.Skip("no native publication")
	}
	if mode := os.Getenv("EVA_PUBLISH_CHILD"); mode != "" {
		p := os.Getenv("EVA_PUBLISH_PARENT")
		j, e := resource.OpenLifecycleJournal(filepath.Join(p, "journal"))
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
		_, e = NewDiskLab(j).publish(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, p, "restored", bytes.NewReader(b), logicalHH, w, labLimits, o, nil, ops)
		t.Fatal("child returned", e)
		return
	}
	for _, mode := range []string{"before", "after"} {
		t.Run(mode, func(t *testing.T) {
			p := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestPublishInterrupted$")
			cmd.Env = append(os.Environ(), "EVA_PUBLISH_CHILD="+mode, "EVA_PUBLISH_PARENT="+p)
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
				time.Sleep(20 * time.Millisecond)
			}
			if e := cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			if e := cmd.Wait(); e == nil {
				t.Fatal("child clean exit")
			}
			j, e := resource.OpenLifecycleJournal(filepath.Join(p, "journal"))
			if e != nil {
				t.Fatal(e)
			}
			defer j.Close()
			snap, e := j.Snapshot()
			if e != nil || snap.Pending != 1 || snap.DiskBytes != labLimits.TotalBytes {
				t.Fatal(snap, e)
			}
			dest := filepath.Join(p, "restored")
			ls, e := filepath.Glob(filepath.Join(p, ".eva-monolith-*"))
			if e != nil {
				t.Fatal(e)
			}
			if mode == "before" {
				if _, e = os.Lstat(dest); !os.IsNotExist(e) || len(ls) != 1 {
					t.Fatal(ls, e)
				}
			} else {
				if len(ls) != 0 {
					t.Fatal(ls)
				}
				got, e := os.ReadFile(filepath.Join(dest, "資料", "Über.txt"))
				if e != nil || string(got) != "synthetic disk data" {
					t.Fatal(got, e)
				}
			}
			b, w, o := logicalFixture(t, logicalHH, diskRecords())
			if _, e = NewDiskLab(j).PublishSynthetic(context.Background(), resource.JournalID{2}, labLimits.TotalBytes, p, "second", bytes.NewReader(b), logicalHH, w, labLimits, o, nil); !errors.Is(e, resource.ErrJournal) {
				t.Fatal(e)
			}
		})
	}
}

func TestPublishActualGiB(t *testing.T) {
	if testing.Short() || !nativePublishSupported {
		t.Skip("actual disk publication fixture")
	}
	p, j, lab := diskLabFixture(t)
	const count = 1033
	plainData := bytes.Repeat([]byte{0x42}, MaxLogicalChunk)
	plain := data(DataRaw, plainData, uint32(len(plainData)))
	h := sha256.New()
	for i := 0; i < count; i++ {
		h.Write(plainData)
	}
	var d [32]byte
	copy(d[:], h.Sum(nil))
	a := testAEAD(t)
	hh := sha256.Sum256([]byte("publication lab synthetic fixture"))
	g := &logicalGenerator{a: a, h: hh, count: count, plain: plain, digest: d}
	n := uint64(count) * uint64(len(plainData))
	wire := uint64(len(entry(KindFile, "large.bin", n))+len(endFile(nil))+len(endArchive(1, 1, n))) + uint64(count)*uint64(len(plain)) + uint64(count+3)*(PrefixSize+TagSize)
	res, e := lab.PublishSynthetic(context.Background(), resource.JournalID{1}, n+(32<<20), p, "restored", g, hh, Limits{count + 3, wire}, LogicalLimits{1, n, n}, func(i uint64, aad, ct []byte) ([]byte, error) { return a.Open(nil, nonce(i), ct, aad) }, nil)
	if e != nil || !res.Published || !res.DirectorySynced || res.Retained || res.Summary != (Summary{1, 1, n}) {
		t.Fatal(res, e)
	}
	f, e := os.Open(filepath.Join(res.Destination, "large.bin"))
	if e != nil {
		t.Fatal(e)
	}
	h.Reset()
	got, e := io.Copy(h, f)
	ce := f.Close()
	if e != nil || ce != nil || uint64(got) != n || !bytes.Equal(h.Sum(nil), d[:]) {
		t.Fatal(got, e, ce)
	}
	snap, e := j.Snapshot()
	if e != nil || snap.DiskBytes != 0 {
		t.Fatal(snap, e)
	}
	t.Logf("published and reread %d bytes; authenticated %d wire bytes", n, wire)
}
