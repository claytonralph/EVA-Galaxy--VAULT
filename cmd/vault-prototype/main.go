package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/application"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/seal"
)

const version = "1.0.0-prototype.4"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	control, args, cancel := application.LaboratoryControl(ctx, os.Args[1:], os.Stdin)
	code := run(control, args, os.Stdout, os.Stderr)
	cancel()
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	cleanup := len(args) > 0 && args[0] == "--cleanup"
	if cleanup {
		args = args[1:]
	}
	if !cleanup && len(args) == 1 && args[0] == "--version" {
		fmt.Fprintln(out, "EVA-GALAXY VAULT", version)
		return 0
	}
	if len(args) == 3 && args[0] == "test-folder" && args[1] == "--non-sensitive" {
		fmt.Fprintln(out, "EVA-GALAXY VAULT", version, "| NON-SENSITIVE LAB TEST ONLY")
		if err := testFolder(ctx, args[2], out, cleanup); err != nil {
			fmt.Fprintln(errOut, "FOLDER TEST FAILED:", err)
			return 1
		}
		fmt.Fprintln(out, "FOLDER TEST PASSED | Production readiness: NO")
		return 0
	}
	if len(args) != 0 && (len(args) != 1 || args[0] != "demo") {
		fmt.Fprintln(errOut, "Usage: vault-prototype [--cleanup] [demo|--version|test-folder --non-sensitive <absolute-test-folder>]. No operational credentials.")
		return 2
	}
	fmt.Fprintln(out, "EVA-GALAXY VAULT", version, "| SYNTHETIC LAB ONLY")
	if err := demo(ctx, out, cleanup); err != nil {
		fmt.Fprintln(errOut, "DEMO FAILED:", err)
		return 1
	}
	fmt.Fprintln(out, "DEMO PASSED | Production readiness: NO")
	return 0
}

// pipeSource bridges a single trusted synchronous producer to a reader. The
// reader is closed and the producer joined on every return, including panic.
// This is used only for the demo's private regular files.
func pipeSource(consume func(io.Writer) error, use func(io.Reader) error) (err error) {
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		var e error
		defer func() {
			if recover() != nil {
				e = errors.New("demo source producer panic")
			}
			_ = w.CloseWithError(e)
			done <- e
		}()
		e = consume(w)
	}()
	defer func() { _ = r.Close(); err = errors.Join(err, <-done) }()
	return use(r)
}

func demo(ctx context.Context, out io.Writer, cleanup bool) (err error) {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("cancelled")
	}
	base, err := os.MkdirTemp("", "eva-vault-prototype-")
	if err != nil {
		return err
	}
	base, err = filepath.Abs(base)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Synthetic workspace:", base)
	completed := false
	defer workspaceFinish(base, cleanup, out)(&err, &completed)
	root := filepath.Join(base, "source")
	if err = os.Mkdir(root, 0700); err != nil {
		return err
	}
	if err = os.Mkdir(filepath.Join(root, "folder"), 0700); err != nil {
		return err
	}
	files := map[string][]byte{"readme.txt": []byte("EVA-GALAXY VAULT public demonstration fixture\n"), "folder/sample.bin": bytes.Repeat([]byte("public fixture "), 90000), "empty.txt": nil}
	for name, data := range files {
		if err = os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), data, 0600); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "[1/6] Generated sample files")
	err = roundTrip(ctx, root, base, []nexus.Entry{{Path: "readme.txt"}, {Path: "folder", Directory: true}, {Path: "empty.txt"}}, out)
	completed = true
	return err
}

// testFolder is deliberately a one-session validation of explicitly selected
// non-sensitive data, not a backup or operational credential route.
func testFolder(ctx context.Context, root string, out io.Writer, cleanup bool) (err error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return errors.New("absolute stable test folder required")
	}
	before, err := os.Lstat(root)
	if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return errors.New("regular test folder required")
	}
	f, err := os.Open(root)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(info, before) {
		return errors.New("test folder changed")
	}
	var selected []nexus.Entry
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		children, e := f.ReadDir(1)
		if e == io.EOF && len(children) == 0 {
			break
		}
		if e != nil || len(children) != 1 {
			return errors.New("test folder read failed")
		}
		child := children[0]
		if len(selected) >= nexus.MaxLabStageEntries || child.Type()&os.ModeSymlink != 0 {
			return errors.New("unsupported test folder or entry limit exceeded")
		}
		selected = append(selected, nexus.Entry{Path: child.Name(), Directory: child.IsDir()})
	}
	if len(selected) == 0 {
		return errors.New("select a nonempty test folder")
	}
	// Resolve the temporary parent before creating anything; never create a
	// workspace inside the selected source. Both locations must be stable.
	resolvedRoot, e := filepath.EvalSymlinks(root)
	if e != nil {
		return e
	}
	temp, e := filepath.Abs(os.TempDir())
	if e != nil {
		return e
	}
	resolvedTemp, e := filepath.EvalSymlinks(temp)
	if e != nil {
		return e
	}
	rel, e := filepath.Rel(resolvedRoot, resolvedTemp)
	if e == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
		return errors.New("temporary directory is inside selected source; choose a different folder")
	}
	base, err := os.MkdirTemp(resolvedTemp, "eva-vault-folder-test-")
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Test workspace:", base)
	completed := false
	defer workspaceFinish(base, cleanup, out)(&err, &completed)
	fmt.Fprintln(out, "[1/6] Selected non-sensitive test folder; originals will not be modified")
	err = roundTrip(ctx, root, base, selected, out)
	completed = true
	return err
}

func roundTrip(ctx context.Context, root, base string, selected []nexus.Entry, out io.Writer) error {
	b := nexus.RestoreBudget{Entries: nexus.MaxLabStageEntries, TotalBytes: nexus.MaxLabStageBytes, FileBytes: nexus.MaxLabStageBytes}
	plan, err := nexus.PlanLabSelection(ctx, root, selected, b)
	if err != nil {
		return err
	}
	var total uint64
	for _, entry := range plan.Entries() {
		total += entry.Bytes
	}
	b.TotalBytes = total
	b.FileBytes = total
	outputLimit := int64(total) + (2 << 20)
	scratchLimit := int64(total) + (1 << 20)
	diskCreate := uint64(outputLimit+scratchLimit) + (32 << 20)
	diskRestore := uint64(outputLimit+1) + total + (32 << 20)
	work := max(total+uint64(outputLimit+scratchLimit), 3*uint64(outputLimit+1)+total)
	keys := make([]byte, 64)
	defer clear(keys)
	if _, err = rand.Read(keys); err != nil {
		return err
	}
	seed := make([]byte, 32)
	defer clear(seed)
	if _, err = rand.Read(seed); err != nil {
		return err
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return err
	}
	pk := sk.PublicKey().Bytes()
	pin := sha256.Sum256(pk)
	sign := func(p []byte) ([]byte, error) {
		return sk.SignDeterministic(p, &mldsa.Options{Context: "EVA-GALAXY VAULT SEAL LAB 01"})
	}
	j, err := resource.OpenLifecycleJournal(filepath.Join(base, "lifecycle.journal"))
	if err != nil {
		return err
	}
	defer j.Close()
	pool := resource.NewBudgetPool(1, resource.Budget{MemoryBytes: 64 << 20, DiskBytes: max(diskCreate, diskRestore), WorkUnits: work})
	inner := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: total + uint64(outputLimit+1)})
	staging := nexus.NewJournaledStaging(nexus.NewStagingCapacity(pool, inner, 1<<20), j)
	var expected []nexus.ContentEntry
	archive := filepath.Join(base, "sample.vlc1.lab")
	verify := func(c context.Context, r io.Reader) error {
		_, e := seal.VerifyLabCapsule(c, r, keys[:32], keys[32:], &pin, b)
		return e
	}
	result, reconcile, err := staging.ArchiveStreamWithScratch(ctx, resource.JournalID{1}, nexus.LabLifecycleCosts{MemoryBytes: 64 << 20, DiskBytes: diskCreate}, root, selected, archive, nexus.LabArchiveBudget{Source: b, OutputBytes: outputLimit}, scratchLimit, func(c context.Context, entries []nexus.ContentEntry, consume func(io.Writer) error, scratch io.ReadWriteSeeker, dst io.Writer) error {
		expected = append([]nexus.ContentEntry(nil), entries...)
		return pipeSource(consume, func(r io.Reader) error {
			_, e := seal.WriteLabCapsule(c, r, scratch, dst, entries, b, keys[:32], keys[32:], pk, sign)
			return e
		})
	}, verify)
	if err != nil || !result.Output.Published || reconcile != nil || result.ScratchResidue != "" || result.Output.Residue != "" {
		return fmt.Errorf("archive creation: %v; published=%t; scratch residue=%q; output residue=%q", err, result.Output.Published, result.ScratchResidue, result.Output.Residue)
	}
	fmt.Fprintln(out, "[2/6] Streamed, signed, verified and published capsule:", result.Output.Bytes, "bytes")
	restore := func(id byte, name string, extra bool) (nexus.LabTreePublication, error) {
		f, e := os.Open(archive)
		if e != nil {
			return nexus.LabTreePublication{}, e
		}
		defer f.Close()
		var r io.Reader = f
		if extra {
			r = io.MultiReader(f, bytes.NewReader([]byte{0}))
		}
		res, clearCharge, e := staging.RestoreStreamWithScratch(ctx, resource.JournalID{id}, nexus.LabLifecycleCosts{MemoryBytes: 64 << 20, DiskBytes: diskRestore}, r, nexus.LabRestoreOperationBudget{InputBytes: result.Output.Bytes + 1, Restore: b}, base, name, func(c context.Context, r io.ReadSeeker, budget nexus.RestoreBudget, parent, name string) (nexus.LabTreePublication, error) {
			return seal.RestoreLabCapsuleSeekable(c, r, keys[:32], keys[32:], &pin, budget, parent, name)
		})
		if clearCharge != nil || res.Tree.Residue != "" || res.ScratchResidue != "" {
			return res.Tree, fmt.Errorf("unresolved restore cleanup: %v; scratch=%q; tree=%q", e, res.ScratchResidue, res.Tree.Residue)
		}
		return res.Tree, e
	}
	restored, err := restore(2, "restored", false)
	if err != nil || !restored.Published {
		return fmt.Errorf("restore: %v", err)
	}
	fmt.Fprintln(out, "[3/6] Authenticated streaming restore published")
	for _, dir := range []string{root, restored.Directory} {
		checked, e := nexus.PlanLabSelection(ctx, dir, selected, b)
		if e != nil {
			return e
		}
		entries, e := checked.LabContentManifest(ctx)
		if e != nil || !reflect.DeepEqual(entries, expected) {
			return errors.New("source or restored manifest differs from authenticated snapshot")
		}
	}
	fmt.Fprintln(out, "[4/6] Original and restored file sizes and SHA-256 digests match")
	rejected, err := restore(3, "rejected", true)
	if err == nil || rejected.Published || rejected.Residue != "" {
		return errors.New("invalid archive not rejected cleanly")
	}
	if _, e := os.Lstat(filepath.Join(base, "rejected")); !os.IsNotExist(e) {
		return errors.New("unexpected rejected output")
	}
	fmt.Fprintln(out, "[5/6] Trailing-data archive rejected without publication")
	snap, err := j.Snapshot()
	if err != nil || snap.Pending != 0 || snap.Retained != 0 || snap.DiskBytes != 0 {
		return errors.New("unresolved journal")
	}
	n, used, retained := pool.LifecycleSnapshot()
	if n != 0 || used != (resource.Budget{}) || retained != 0 || inner.Used() != (resource.Limits{}) {
		return errors.New("unresolved resource reservation")
	}
	fmt.Fprintln(out, "[6/6] Journal and resource reservations clear")
	fmt.Fprintln(out, "Ephemeral keys are not saved; capsule cannot be reopened after exit.")
	return ctx.Err()
}
