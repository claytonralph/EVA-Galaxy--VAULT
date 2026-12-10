package seal

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

const reopenSize = 64 << 20

// This is an isolated TEST-BINARY protocol, not an application credential
// route. Random keys and a signer pin are provided by the parent fixture.
// The only archive contents are deterministic public synthetic bytes.
func TestReopenFullLabArchive(t *testing.T) {
	if base := os.Getenv("VAULT_TEST_REOPEN_WORKSPACE"); base != "" {
		reopenChild(t, base)
		return
	}
	base := t.TempDir()
	ctx := context.Background()
	source, err := os.Create(filepath.Join(base, "source"))
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 32<<10)
	for i := range chunk {
		chunk[i] = byte(i % 251)
	}
	h := sha256.New()
	for n := 0; n < reopenSize/len(chunk); n++ {
		if _, e := io.MultiWriter(source, h).Write(chunk); e != nil {
			t.Fatal(e)
		}
	}
	if _, err = source.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	budget := nexus.RestoreBudget{Entries: 1, TotalBytes: reopenSize, FileBytes: reopenSize}
	entry := nexus.ContentEntry{PlannedEntry: nexus.PlannedEntry{Entry: nexus.Entry{Path: "sample.bin"}, Bytes: reopenSize}, Digest: digest}
	keys := make([]byte, 64)
	defer clear(keys)
	if _, err = rand.Read(keys); err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	defer clear(seed)
	if _, err = rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	pin := sha256.Sum256(pk)
	scratch, err := os.CreateTemp(base, "scratch-")
	if err != nil {
		t.Fatal(err)
	}
	archive, err := os.Create(filepath.Join(base, "sample.lab"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = WriteLabCapsule(ctx, source, scratch, archive, []nexus.ContentEntry{entry}, budget, keys[:32], keys[32:], pk, func(p []byte) ([]byte, error) { return sk.SignDeterministic(p, &mldsa.Options{Context: labContext}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []*os.File{source, scratch, archive} {
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.Remove(scratch.Name()); err != nil {
		t.Fatal(err)
	}
	// The fixture is private and temporary. No operational credential file is
	// produced by the shipped prototype. Remove test material on every return.
	fixture := append(append([]byte{}, keys...), pin[:]...)
	defer clear(fixture)
	path := filepath.Join(base, "test-only-keys")
	if err = os.WriteFile(path, fixture, 0600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	cmd := exec.Command(os.Args[0], "-test.run=^TestReopenFullLabArchive$", "-test.v")
	cmd.Env = append(os.Environ(), "VAULT_TEST_REOPEN_WORKSPACE="+base)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	} else {
		t.Log(string(out))
	}
	for _, p := range []string{filepath.Join(base, "source"), filepath.Join(base, "restored", "sample.bin")} {
		f, e := os.Open(p)
		if e != nil {
			t.Fatal(e)
		}
		hh := sha256.New()
		n, e := io.Copy(hh, f)
		ce := f.Close()
		if e != nil || ce != nil || n != reopenSize || string(hh.Sum(nil)) != string(digest[:]) {
			t.Fatal(p, n, e, ce)
		}
	}
	t.Log("64 MiB archive reopened in independent test process; source and restored SHA-256 match")
}
func reopenChild(t *testing.T, base string) {
	ctx := context.Background()
	keys, err := os.ReadFile(filepath.Join(base, "test-only-keys"))
	if err != nil || len(keys) != 96 {
		t.Fatal("fixture keys", err)
	}
	defer clear(keys)
	var pin [32]byte
	copy(pin[:], keys[64:])
	archive, err := os.Open(filepath.Join(base, "sample.lab"))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	info, err := archive.Stat()
	if err != nil {
		t.Fatal(err)
	}
	cap := info.Size()
	budget := nexus.RestoreBudget{Entries: 1, TotalBytes: reopenSize, FileBytes: reopenSize}
	cost := nexus.LabLifecycleCosts{MemoryBytes: 64 << 20, DiskBytes: uint64(cap) + reopenSize + 1<<20}
	pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: cost.MemoryBytes, DiskBytes: cost.DiskBytes, WorkUnits: 3*uint64(cap) + reopenSize})
	inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(cap) + reopenSize})
	j, err := resource.OpenLifecycleJournal(filepath.Join(base, "reopen.journal"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	s := nexus.NewJournaledStaging(nexus.NewStagingCapacity(pool, inner, 0), j)
	result, clearCharge, err := s.RestoreStreamWithScratch(ctx, resource.JournalID{1}, cost, archive, nexus.LabRestoreOperationBudget{InputBytes: cap, Restore: budget}, base, "restored", func(c context.Context, r io.ReadSeeker, b nexus.RestoreBudget, p, n string) (nexus.LabTreePublication, error) {
		return RestoreLabCapsuleSeekable(c, r, keys[:32], keys[32:64], &pin, b, p, n)
	})
	if err != nil || !result.Tree.Published || result.Tree.Residue != "" || result.ScratchResidue != "" || clearCharge != nil {
		t.Fatal(result, err)
	}
	snap, err := j.Snapshot()
	if err != nil || snap.Pending+snap.Retained != 0 || snap.DiskBytes != 0 {
		t.Fatal(snap, err)
	}
	if n, b, d := pool.LifecycleSnapshot(); n != 0 || b != (resource.Budget{}) || d != 0 || inner.Used() != (resource.Limits{}) {
		t.Fatal(n, b, d)
	}
}
