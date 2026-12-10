//go:build go1.27

package labarchive

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/application"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// Laboratory-only persistent accounting. A stale exclusive directory or
// unresolved journal blocks new work; no automatic recovery or deletion.
// This assumes a stable, private parent, not a hostile filesystem.
const fixtureCharge = uint64(512 << 20) // conservative declared charge, not measured usage
const fixtureLock = ".eva-fixture-operation"
const fixtureJournal = "fixture-accounting.vj01"

type fixtureGuard struct {
	parent, lock         string
	parentInfo, lockInfo os.FileInfo
	journal              *resource.LifecycleJournal
	id                   resource.JournalID
}

func stableFixtureDir(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, os.ErrInvalid
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, os.ErrInvalid
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, os.ErrInvalid
	}
	return info, nil
}

func (g *fixtureGuard) stable() bool {
	p, e := stableFixtureDir(g.parent)
	if e != nil || !os.SameFile(p, g.parentInfo) {
		return false
	}
	d, e := os.Lstat(g.lock)
	return e == nil && d.IsDir() && os.SameFile(d, g.lockInfo)
}

func beginFixtureGuard(parent string) (*fixtureGuard, error) {
	p, e := stableFixtureDir(parent)
	if e != nil {
		return nil, e
	}
	g := &fixtureGuard{parent: parent, parentInfo: p, lock: filepath.Join(parent, fixtureLock)}
	if e = os.Mkdir(g.lock, 0700); e != nil {
		return nil, e
	}
	// Once acquired, any uncertain failure retains the lock for manual review.
	g.lockInfo, e = os.Lstat(g.lock)
	if e != nil || !g.stable() {
		return nil, os.ErrInvalid
	}
	entries, e := boundedRecoveryInventory(parent)
	if e != nil || len(entries) != 1 || entries[0] != fixtureLock {
		return nil, resource.ErrJournal
	}
	g.journal, e = resource.OpenLifecycleJournal(filepath.Join(parent, fixtureJournal))
	if e != nil {
		return nil, e
	}
	fail := func(err error) (*fixtureGuard, error) { _ = g.journal.Close(); return nil, err }
	snap, e := g.journal.Snapshot()
	if e != nil || snap.DiskBytes != 0 || snap.Pending != 0 || snap.Retained != 0 {
		return fail(resource.ErrJournal)
	}
	if _, e = rand.Read(g.id[:]); e != nil {
		return fail(e)
	}
	if e = g.journal.Begin(g.id, fixtureCharge); e != nil {
		return fail(e)
	}
	return g, nil
}

func (g *fixtureGuard) finish(clean bool) error {
	if !g.stable() {
		_ = g.journal.Close()
		return resource.ErrJournal
	}
	if clean {
		entries, e := boundedRecoveryInventory(g.parent)
		clean = e == nil && len(entries) == 1 && entries[0] == fixtureLock
	}
	e := g.journal.Finish(g.id, clean)
	e = errors.Join(e, g.journal.Close())
	if e != nil || !clean || !g.stable() {
		return errors.Join(e, resource.ErrJournal)
	}
	// Remove only the original, empty lock directory. Never recursively delete.
	return os.Remove(g.lock)
}

// Copy only bounded ciphertext, then authenticate and compare the copy to the
// expected digest before invoking credential processing. The caller owns the
// private scratch session and must report uncertain cleanup.
func snapshotFixture(ctx context.Context, source string, s *scratchSession, expected string) (string, error) {
	f, e := s.create("capsule")
	if e != nil {
		return "", e
	}
	digest, e := application.InspectStableFile(ctx, source, int64(MaxArchiveBytes), func(r io.Reader, n int64) (string, error) {
		h := sha256.New()
		_, err := io.Copy(io.MultiWriter(f, h), r)
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	})
	if e != nil || digest != expected || !s.stable() || f.Sync() != nil {
		return "", ErrPublic
	}
	return filepath.Join(s.path, "capsule"), nil
}

// Read at most 4097 names; reject large inventories rather than scanning
// arbitrary trees. A journal is reported separately from potential residues.
func boundedRecoveryInventory(parent string) ([]string, error) {
	before, e := stableFixtureDir(parent)
	if e != nil {
		return nil, e
	}
	f, e := os.Open(parent)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(before, opened) {
		return nil, os.ErrInvalid
	}
	entries, e := f.ReadDir(4097)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(entries) > 4096 {
		return nil, os.ErrInvalid
	}
	after, e := stableFixtureDir(parent)
	if e != nil || !os.SameFile(before, after) {
		return nil, os.ErrInvalid
	}
	var out []string
	for _, entry := range entries {
		n := entry.Name()
		if n == fixtureLock || strings.HasPrefix(n, scratchPrefix) || strings.HasPrefix(n, ".eva-tree-") || strings.HasPrefix(n, ".eva-output-") || strings.HasPrefix(n, ".eva-stage-") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

func TestFixtureGuardCleanAndExclusive(t *testing.T) {
	p := t.TempDir()
	g, e := beginFixtureGuard(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = beginFixtureGuard(p); e == nil {
		t.Fatal("concurrent admission")
	}
	snap, e := g.journal.Snapshot()
	if e != nil || snap.Pending != 1 || snap.DiskBytes != fixtureCharge {
		t.Fatal(snap, e)
	}
	if e = g.finish(true); e != nil {
		t.Fatal(e)
	}
	g, e = beginFixtureGuard(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.finish(true); e != nil {
		t.Fatal(e)
	}
}
func TestFixtureGuardRetained(t *testing.T) {
	p := t.TempDir()
	g, e := beginFixtureGuard(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.finish(false); e == nil {
		t.Fatal("uncertain cleanup accepted")
	}
	if _, e = beginFixtureGuard(p); e == nil {
		t.Fatal("retained operation accepted")
	}
	j, e := resource.OpenLifecycleJournal(filepath.Join(p, fixtureJournal))
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	snap, e := j.Snapshot()
	if e != nil || snap.Retained != 1 || snap.DiskBytes != fixtureCharge {
		t.Fatal(snap, e)
	}
	out, e := boundedRecoveryInventory(p)
	if e != nil || len(out) != 1 || out[0] != fixtureLock {
		t.Fatal(out, e)
	}
}
func TestFixtureSnapshotDigest(t *testing.T) {
	p := t.TempDir()
	source := filepath.Join(p, "source")
	data := []byte("public ciphertext fixture")
	if e := os.WriteFile(source, data, 0600); e != nil {
		t.Fatal(e)
	}
	s, e := startScratch(p)
	if e != nil {
		t.Fatal(e)
	}
	defer s.cleanup()
	sum := sha256.Sum256(data)
	path, e := snapshotFixture(context.Background(), source, s, hex.EncodeToString(sum[:]))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(source, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(path)
	if e != nil || string(got) != string(data) {
		t.Fatal(got, e)
	}
	other, e := startScratch(p)
	if e != nil {
		t.Fatal(e)
	}
	defer other.cleanup()
	if _, e = snapshotFixture(context.Background(), source, other, hex.EncodeToString(sum[:])); e == nil {
		t.Fatal("changed source accepted")
	}
}
func TestFixtureGuardCorruptJournal(t *testing.T) {
	p := t.TempDir()
	path := filepath.Join(p, fixtureJournal)
	if e := os.WriteFile(path, []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := beginFixtureGuard(p); e == nil {
		t.Fatal("corruption accepted")
	}
	got, e := os.ReadFile(path)
	if e != nil || string(got) != "broken" {
		t.Fatal(got, e)
	}
}

func TestFixtureGuardInterruptedProcess(t *testing.T) {
	if p := os.Getenv("VAULT_DESKTOP_GUARD_CHILD"); p != "" {
		if _, e := beginFixtureGuard(p); e != nil {
			t.Fatal(e)
		}
		fmt.Println("READY")
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		os.Exit(0)
	}
	p := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestFixtureGuardInterruptedProcess$")
	cmd.Env = append(os.Environ(), "VAULT_DESKTOP_GUARD_CHILD="+p)
	stdin, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	defer stdin.Close()
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	line, e := bufio.NewReader(stdout).ReadString('\n')
	if e != nil || line != "READY\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(line, e)
	}
	if e = cmd.Process.Kill(); e != nil {
		_ = cmd.Wait()
		t.Fatal(e)
	}
	_ = cmd.Wait()
	if _, e = beginFixtureGuard(p); e == nil {
		t.Fatal("interrupted operation accepted")
	}
	j, e := resource.OpenLifecycleJournal(filepath.Join(p, fixtureJournal))
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	snap, e := j.Snapshot()
	if e != nil || snap.Pending != 1 || snap.DiskBytes != fixtureCharge {
		t.Fatal(snap, e)
	}
}
func TestFixtureGuardExistingResidue(t *testing.T) {
	p := t.TempDir()
	path := filepath.Join(p, scratchPrefix+"unknown")
	if e := os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := beginFixtureGuard(p); e == nil {
		t.Fatal("unknown residue admitted")
	}
	if _, e := os.Stat(path); e != nil {
		t.Fatal(e)
	}
}
