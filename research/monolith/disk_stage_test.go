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
	"runtime"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func diskLabFixture(t *testing.T) (string, *resource.LifecycleJournal, *DiskLab) {
	t.Helper()
	p := t.TempDir()
	j, e := resource.OpenLifecycleJournal(filepath.Join(p, "journal"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { j.Close() })
	return p, j, NewDiskLab(j)
}
func assertClean(t *testing.T, p string, j *resource.LifecycleJournal) {
	t.Helper()
	snap, e := j.Snapshot()
	if e != nil || snap.Pending != 0 || snap.Retained != 0 || snap.DiskBytes != 0 {
		t.Fatal(snap, e)
	}
	ls, e := os.ReadDir(p)
	if e != nil || len(ls) != 1 || ls[0].Name() != "journal" {
		t.Fatal(ls, e)
	}
}
func diskRecords() [][]byte {
	p := []byte("synthetic disk data")
	return [][]byte{entry(KindDirectory, "資料", 0), entry(KindFile, "資料/Über.txt", uint64(len(p))), data(DataRaw, p, uint32(len(p))), endFile(p), entry(KindFile, "empty", 0), endFile(nil), endArchive(3, 2, uint64(len(p)))}
}
func TestDiskLabRoundTrip(t *testing.T) {
	p, j, lab := diskLabFixture(t)
	b, w, o := logicalFixture(t, logicalHH, diskRecords())
	res, e := lab.Validate(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, p, bytes.NewReader(b), logicalHH, w, labLimits, o, nil)
	if e != nil || res.Summary != (Summary{3, 2, 19}) || res.Retained || res.ResidueHint != "" {
		t.Fatal(res, e)
	}
	assertClean(t, p, j)
}
func TestDiskLabFailureCleanup(t *testing.T) {
	for _, mode := range []string{"tamper late", "trailing", "cancel late", "bad digest", "quota", "wrong header"} {
		t.Run(mode, func(t *testing.T) {
			p, j, lab := diskLabFixture(t)
			rec := diskRecords()
			if mode == "bad digest" {
				rec[3] = endFile([]byte("wrong"))
			}
			b, w, o := logicalFixture(t, logicalHH, rec)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			hh := logicalHH
			lim := labLimits
			switch mode {
			case "tamper late":
				b[len(b)-1] ^= 1
			case "trailing":
				b = append(b, 0)
			case "cancel late":
				original := o
				o = func(i uint64, a, c []byte) ([]byte, error) {
					p, e := original(i, a, c)
					if i == 3 {
						cancel()
					}
					return p, e
				}
			case "quota":
				lim.FileBytes = 1
			case "wrong header":
				hh[0] ^= 1
			}
			res, e := lab.Validate(ctx, resource.JournalID{1}, labLimits.TotalBytes, p, bytes.NewReader(b), hh, w, lim, o, nil)
			if e == nil || res.Summary != (Summary{}) || res.Retained || res.ResidueHint != "" {
				t.Fatal(res, e)
			}
			if mode == "cancel late" && !errors.Is(e, context.Canceled) {
				t.Fatal("lost cancellation", e)
			}
			assertClean(t, p, j)
		})
	}
}
func TestDiskLabUnexpectedResidue(t *testing.T) {
	p, j, lab := diskLabFixture(t)
	b, w, o := logicalFixture(t, logicalHH, diskRecords())
	original := o
	var foreign string
	o = func(i uint64, a, c []byte) ([]byte, error) {
		if i == 3 {
			ls, e := filepath.Glob(filepath.Join(p, ".eva-monolith-*"))
			if e != nil || len(ls) != 1 {
				t.Fatal(ls, e)
			}
			foreign = filepath.Join(ls[0], "foreign")
			if e = os.WriteFile(foreign, []byte("preserve"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		return original(i, a, c)
	}
	res, e := lab.Validate(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, p, bytes.NewReader(b), logicalHH, w, labLimits, o, nil)
	if e == nil || !res.Retained || res.ResidueHint == "" || res.Summary != (Summary{}) {
		t.Fatal(res, e)
	}
	got, e := os.ReadFile(foreign)
	if e != nil || string(got) != "preserve" {
		t.Fatal(string(got), e)
	}
	snap, e := j.Snapshot()
	if e != nil || snap.Retained != 1 || snap.DiskBytes != labLimits.TotalBytes {
		t.Fatal(snap, e)
	}
	if _, e = lab.Validate(context.Background(), resource.JournalID{2}, labLimits.TotalBytes, p, bytes.NewReader(b), logicalHH, w, labLimits, o, nil); !errors.Is(e, resource.ErrJournal) {
		t.Fatal(e)
	}
}
func TestDiskStageIdentityAndReadback(t *testing.T) {
	for _, mode := range []string{"changed bytes", "replacement", "symlink", "foreign nested"} {
		t.Run(mode, func(t *testing.T) {
			p := t.TempDir()
			s, e := newDiskStage(context.Background(), p, labLimits)
			if e != nil {
				t.Fatal(e)
			}
			if e = s.Directory("folder"); e != nil {
				t.Fatal(e)
			}
			if e = s.BeginFile("folder/file", 3); e != nil {
				t.Fatal(e)
			}
			if _, e = s.Write([]byte("abc")); e != nil {
				t.Fatal(e)
			}
			if e = s.EndFile(); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(p, s.name, "folder", "file")
			switch mode {
			case "changed bytes":
				e = os.WriteFile(path, []byte("xyz"), 0600)
			case "replacement":
				e = os.Rename(path, path+".original")
				if e == nil {
					e = os.WriteFile(path, []byte("abc"), 0600)
				}
			case "symlink":
				if runtime.GOOS == "windows" {
					s.Abort()
					t.Skip("symlink privilege not assumed")
				}
				e = os.Rename(path, path+".original")
				if e == nil {
					e = os.Symlink("file.original", path)
				}
			case "foreign nested":
				e = os.WriteFile(path+".foreign", []byte("foreign"), 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = s.verify(); e == nil {
				t.Fatal("mutation accepted")
			}
			e = s.Abort()
			if mode == "changed bytes" {
				if e != nil {
					t.Fatal(e)
				}
			} else {
				if e == nil {
					t.Fatal("unexpected tree removed")
				}
				if _, e = os.Lstat(path); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}
func TestDiskLabConcurrentAndAdmission(t *testing.T) {
	p, j, lab := diskLabFixture(t)
	b, w, o := logicalFixture(t, logicalHH, diskRecords())
	if _, e := lab.Validate(context.Background(), resource.JournalID{1}, 1, p, bytes.NewReader(b), logicalHH, w, labLimits, o, nil); e == nil {
		t.Fatal("unfunded admitted")
	}
	assertClean(t, p, j)
	original := o
	o = func(i uint64, a, c []byte) ([]byte, error) {
		if i == 0 {
			if _, e := lab.Validate(context.Background(), resource.JournalID{2}, labLimits.TotalBytes, p, bytes.NewReader(b), logicalHH, w, labLimits, original, nil); !errors.Is(e, resource.ErrAdmission) {
				t.Fatal(e)
			}
		}
		return original(i, a, c)
	}
	if _, e := lab.Validate(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, p, bytes.NewReader(b), logicalHH, w, labLimits, o, nil); e != nil {
		t.Fatal(e)
	}
	assertClean(t, p, j)
}
func TestDiskLabActualGiB(t *testing.T) {
	if testing.Short() {
		t.Skip("actual disk GiB fixture")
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
	hh := sha256.Sum256([]byte("disk lab public synthetic fixture"))
	g := &logicalGenerator{a: a, h: hh, count: count, plain: plain, digest: d}
	n := uint64(count) * uint64(len(plainData))
	wire := uint64(len(entry(KindFile, "large.bin", n))+len(endFile(nil))+len(endArchive(1, 1, n))) + uint64(count)*uint64(len(plain)) + uint64(count+3)*(PrefixSize+TagSize)
	res, e := lab.Validate(context.Background(), resource.JournalID{1}, n+(32<<20), p, g, hh, Limits{count + 3, wire}, LogicalLimits{1, n, n}, func(i uint64, aad, ct []byte) ([]byte, error) { return a.Open(nil, nonce(i), ct, aad) }, nil)
	if e != nil || res.Summary != (Summary{1, 1, n}) || res.Retained {
		t.Fatal(res, e)
	}
	assertClean(t, p, j)
	t.Logf("wrote and reread %d logical bytes; authenticated %d wire bytes; no publication", n, wire)
}
func TestDiskLabInterrupted(t *testing.T) {
	if os.Getenv("EVA_DISK_LAB_CHILD") == "1" {
		p := os.Getenv("EVA_DISK_LAB_PARENT")
		j, e := resource.OpenLifecycleJournal(filepath.Join(p, "journal"))
		if e != nil {
			t.Fatal(e)
		}
		b, w, o := logicalFixture(t, logicalHH, diskRecords())
		orig := o
		o = func(i uint64, a, c []byte) ([]byte, error) {
			if i == 3 {
				if e := os.WriteFile(filepath.Join(p, "ready"), []byte("ready"), 0600); e != nil {
					t.Fatal(e)
				}
				for {
					time.Sleep(time.Second)
				}
			}
			return orig(i, a, c)
		}
		_, e = NewDiskLab(j).Validate(context.Background(), resource.JournalID{1}, labLimits.TotalBytes, p, bytes.NewReader(b), logicalHH, w, labLimits, o, nil)
		t.Fatal("child returned", e)
		return
	}
	p := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestDiskLabInterrupted$")
	cmd.Env = append(os.Environ(), "EVA_DISK_LAB_CHILD=1", "EVA_DISK_LAB_PARENT="+p)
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
		t.Fatal("child unexpectedly clean")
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
	ls, e := filepath.Glob(filepath.Join(p, ".eva-monolith-*"))
	if e != nil || len(ls) != 1 {
		t.Fatal(ls, e)
	}
	b, w, o := logicalFixture(t, logicalHH, diskRecords())
	if _, e = NewDiskLab(j).Validate(context.Background(), resource.JournalID{2}, labLimits.TotalBytes, p, bytes.NewReader(b), logicalHH, w, labLimits, o, nil); !errors.Is(e, resource.ErrJournal) {
		t.Fatal(e)
	}
	if _, e = os.Stat(ls[0]); e != nil {
		t.Fatal(e)
	}
}

var _ io.Writer = (*diskStage)(nil)

func TestDiskStageDeclaredSizeAndEarlyCancel(t *testing.T) {
	p, j, lab := diskLabFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b, w, o := logicalFixture(t, logicalHH, diskRecords())
	if _, e := lab.Validate(ctx, resource.JournalID{1}, labLimits.TotalBytes, p, bytes.NewReader(b), logicalHH, w, labLimits, o, nil); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	assertClean(t, p, j)
	s, e := newDiskStage(context.Background(), p, labLimits)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.BeginFile("file", 3); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Write([]byte("abc")); e != nil {
		t.Fatal(e)
	}
	if e = s.file.Truncate(4); e != nil {
		t.Fatal(e)
	}
	if e = s.EndFile(); e == nil {
		t.Fatal("wrong size accepted")
	}
	if e = s.Abort(); e != nil {
		t.Fatal(e)
	}
	assertClean(t, p, j)
}
