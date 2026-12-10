//go:build go1.27

package nexus2

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/fsidentity"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/space"
)

// StagePrefix names private staging directories; the suffix is the journal
// operation ID in hex, so recovery inventory can link residue to its record.
const StagePrefix = ".eva-nx2-stage-"

// FSStage stages into a fresh private directory beside the destination, and
// confines every operation beneath it with os.Root (no symlink or ".."
// escape). Every create is exclusive (O_EXCL / Mkdir), so a collision that
// the name policy did not predict (e.g. a filesystem alias) fails closed.
type FSStage struct {
	parent, dest, dir string
	root              *os.Root
	f                 *os.File
	left              uint64
	published         bool
	owned             os.FileInfo
	abortUncertain    bool
	dirs              []string
}

// NewFSStage creates parent/StagePrefix+hex(id) (mode 0700). parent must be
// an absolute, existing directory; parent/name must not exist.
func NewFSStage(parent, name string, id resource.JournalID) (*FSStage, error) {
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || !ValidComponent(name) || strings.HasPrefix(name, ".eva-") {
		return nil, ErrStage
	}
	st, err := fsidentity.Lstat(parent)
	if err != nil || !st.IsDir() {
		return nil, ErrStage
	}
	dest := filepath.Join(parent, name)
	if _, err := fsidentity.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		return nil, ErrStage
	}
	dir := filepath.Join(parent, StagePrefix+hex.EncodeToString(id[:]))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, ErrStage
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, ErrStage
	}
	owned, err := root.Stat(".")
	if err != nil || !owned.IsDir() || !sameOwnedPath(dir, owned) {
		_ = root.Close()
		return nil, ErrStage
	}
	return &FSStage{parent: parent, dest: dest, dir: dir, root: root, owned: owned}, nil
}

// Dir returns the staging directory (residue path on failure).
func (s *FSStage) Dir() string { return s.dir }

func native(p string) string { return filepath.FromSlash(p) }

func (s *FSStage) Directory(p string) error {
	if s.f != nil {
		return ErrStage
	}
	if err := s.root.Mkdir(native(p), 0o700); err != nil {
		return err
	}
	s.dirs = append(s.dirs, native(p))
	return nil
}

func (s *FSStage) BeginFile(p string, size uint64) error {
	if s.f != nil {
		return ErrStage
	}
	f, err := s.root.OpenFile(native(p), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	s.f, s.left = f, size
	return nil
}

func (s *FSStage) Write(p []byte) error {
	if s.f == nil || uint64(len(p)) > s.left {
		return ErrStage
	}
	n, err := s.f.Write(p)
	s.left -= uint64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return err
}

func (s *FSStage) EndFile() error {
	if s.f == nil || s.left != 0 {
		return ErrStage
	}
	err := s.f.Sync()
	if cerr := s.f.Close(); err == nil {
		err = cerr
	}
	s.f = nil
	return err
}

// Abort discards the staging directory. The directory was created
// exclusively by this stage, so removing it deletes only owned residue.
func (s *FSStage) Abort() error {
	if s.published {
		return nil
	}
	if s.f != nil {
		_ = s.f.Close()
		s.f = nil
	}
	if s.root != nil {
		_ = s.root.Close()
		s.root = nil
	}
	if !sameOwnedPath(s.dir, s.owned) {
		s.abortUncertain = true
		return ErrStage
	}
	err := os.RemoveAll(s.dir)
	if err != nil {
		s.abortUncertain = true
	}
	return err
}

// Publish makes the verified tree visible: fsync the stage directory, rename
// it to the destination WITHOUT replacement, then fsync the parent.
func (s *FSStage) Publish() error { return s.publishWithParentSync(syncDirectory) }

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return syncOpenedDirectory(d)
}

// A failure after the rename is not an unpublished failure. Keep the
// published result and retain the journal charge for explicit reconciliation.
// Directory sync is deliberately fail-closed on unqualified filesystems.
func (s *FSStage) publishWithParentSync(syncParent func(string) error) error {
	if s.f != nil || s.root == nil || s.published || syncParent == nil {
		return ErrStage
	}
	// Sync nested directories before their parents (catalogue parent-first order).
	for i := len(s.dirs) - 1; i >= 0; i-- {
		d, err := s.root.Open(s.dirs[i])
		if err != nil {
			return err
		}
		if err = syncOpenedDirectory(d); err != nil {
			return err
		}
	}
	d, err := s.root.Open(".")
	if err != nil {
		return err
	}
	if err = syncOpenedDirectory(d); err != nil {
		return err
	}
	err = s.root.Close()
	s.root = nil
	if err != nil {
		return err
	}
	if !sameOwnedPath(s.dir, s.owned) {
		return ErrStage
	}
	if err = renameNoReplace(s.dir, s.dest); err != nil {
		return err
	}
	s.published = true
	return syncParent(s.parent)
}

// ExtractResult reports the commit point independently of cleanup.
type ExtractResult struct {
	Published bool
	Directory string
	Residue   string // non-empty: an unpublished staging directory remains
	Summary   Summary
}

// Opener performs the credential step for an inspected archive.
type Opener func(ins *Inspection) (Keys, error)

// ExtractFile is the complete laboratory extraction transaction
// (specification §11): stable-file public pass, credential, journal Begin,
// staged decrypt pass, no-replace publish, journal Finish. The journal may be
// nil only in tests. Nothing is visible at parent/name unless Published.
// Limits are the reader's local quotas, applied to the authenticated catalogue
// before any staging (zero means no additional limit).
var extractionCapacity space.Gate

type Limits struct {
	MaxLogical uint64
	MaxEntries int
}

func ExtractFile(ctx context.Context, archive, parent, name string, pinned []byte, open Opener, codec Codec, limits Limits, journal *resource.LifecycleJournal) (ExtractResult, error) {
	return extractFileWithPublish(ctx, archive, parent, name, pinned, open, codec, limits, journal, (*FSStage).Publish)
}
func extractFileWithPublish(ctx context.Context, archive, parent, name string, pinned []byte, open Opener, codec Codec, limits Limits, journal *resource.LifecycleJournal, publish func(*FSStage) error) (res ExtractResult, err error) {
	return extractFileWithHooks(ctx, archive, parent, name, pinned, open, codec, limits, journal, publish, syncDirectory, NewFSStage)
}

// Separate injected operations permit verification of pre-staging and partial
// stage creation failures without altering the public laboratory API.
func extractFileWithHooks(ctx context.Context, archive, parent, name string, pinned []byte, open Opener, codec Codec, limits Limits, journal *resource.LifecycleJournal, publish func(*FSStage) error, syncParent func(string) error, newStage func(string, string, resource.JournalID) (*FSStage, error)) (res ExtractResult, err error) {
	return extractFileWithRecoveryHooks(ctx, archive, parent, name, pinned, open, codec, limits, journal, publish, syncParent, newStage, nil)
}
func extractFileWithRecoveryHooks(ctx context.Context, archive, parent, name string, pinned []byte, open Opener, codec Codec, limits Limits, journal *resource.LifecycleJournal, publish func(*FSStage) error, syncParent func(string) error, newStage func(string, string, resource.JournalID) (*FSStage, error), beforeBegin func(resource.JournalID, uint64, *Catalogue) error) (res ExtractResult, err error) {
	if ctx == nil || open == nil || publish == nil || syncParent == nil || newStage == nil {
		return res, ErrPublic
	}
	if ctx.Err() != nil {
		return res, ErrCancelled
	}
	f, err := openArchiveInput(archive)
	if err != nil {
		return res, ErrPublic
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 0 {
		return res, ErrPublic
	}
	ins, err := Inspect(ctx, f, uint64(st.Size()), pinned)
	if err != nil {
		return res, err
	}
	if ctx.Err() != nil {
		return res, ErrCancelled
	}
	keys, err := open(ins)
	if err != nil {
		return res, err
	}
	defer keys.Clear()
	if ctx.Err() != nil {
		return res, ErrCancelled
	}
	now, err := f.Stat()
	if err != nil || !os.SameFile(st, now) || now.Size() != st.Size() || !now.ModTime().Equal(st.ModTime()) {
		return res, ErrContent
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return res, ErrContent
	}
	var id resource.JournalID
	if _, err = rand.Read(id[:]); err != nil {
		return res, ErrStage
	}
	begun := false
	finish := func(clean bool) {
		if journal != nil && begun {
			if jerr := journal.Finish(id, clean); jerr != nil {
				err = errors.Join(err, ErrStage, jerr)
			}
		}
	}
	var stage *FSStage
	stageAttempted := false
	var releaseCapacity func()
	defer func() {
		if releaseCapacity != nil {
			releaseCapacity()
		}
	}()
	sum, err := Extract(ctx, f, ins, keys, codec, func(cat *Catalogue) (Stage, error) {
		if limits.MaxLogical != 0 && cat.Logical > limits.MaxLogical || limits.MaxEntries != 0 && len(cat.Entries) > limits.MaxEntries {
			return nil, ErrStage
		}
		_, release, capErr := extractionCapacity.Try(ctx, parent, space.Demand{StagingBytes: max(cat.Logical, 1), OverheadBytes: uint64(len(cat.Entries)+1) * 4096, MarginBytes: 16 << 20})
		if capErr != nil {
			if ctx.Err() != nil {
				return nil, ErrCancelled
			}
			return nil, ErrStage
		}
		releaseCapacity = release
		// Validate the destination and directory-sync support before creating
		// journal or staging state. The exclusive rename still decides the race.
		if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || !ValidComponent(name) || strings.HasPrefix(name, ".eva-") {
			return nil, ErrStage
		}
		if info, e := fsidentity.Lstat(parent); e != nil || !info.IsDir() {
			return nil, ErrStage
		}
		if _, e := fsidentity.Lstat(filepath.Join(parent, name)); !errors.Is(e, os.ErrNotExist) {
			return nil, ErrStage
		}
		if e := syncParent(parent); e != nil {
			return nil, errors.Join(ErrStage, e)
		}
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		charge := cat.Logical + uint64(len(cat.Entries)+1)*4096
		if beforeBegin != nil {
			if err := beforeBegin(id, charge, cat); err != nil {
				return nil, err
			}
		}
		if journal != nil {
			// Declared charge: logical bytes plus one 4 KiB allocation unit per entry.
			if err := journal.Begin(id, charge); err != nil {
				return nil, ErrStage
			}
			begun = true
		}
		stageAttempted = true
		s, err := newStage(parent, name, id)
		if err != nil {
			return nil, err
		}
		stage = s
		return s, nil
	})
	if err != nil {
		// Extract has already called Abort; report residue if it remains.
		if stage != nil && stage.abortUncertain {
			res.Residue = stage.Dir()
			finish(false)
			return res, err
		}
		if stageAttempted || begun {
			path := filepath.Join(parent, StagePrefix+hex.EncodeToString(id[:]))
			if _, lerr := fsidentity.Lstat(path); !errors.Is(lerr, os.ErrNotExist) {
				res.Residue = path
				finish(false)
				return res, err
			}
		}
		finish(true)
		return res, err
	}
	if ctx.Err() != nil {
		err = ErrCancelled
	} else {
		err = publish(stage)
	}
	if err != nil {
		if stage.published {
			res.Published, res.Directory, res.Summary = true, stage.dest, sum
			err = errors.Join(ErrStage, err)
			finish(false)
			return res, err
		}
		if aerr := stage.Abort(); aerr != nil {
			res.Residue = stage.Dir()
			finish(false)
			return res, errors.Join(ErrStage, err, aerr)
		}
		finish(true)
		if errors.Is(err, ErrCancelled) {
			return res, err
		}
		return res, errors.Join(ErrStage, err)
	}
	res.Published, res.Directory, res.Summary = true, stage.dest, sum
	finish(true)
	return res, err
}

// sameOwnedPath is a best-effort identity recheck in a trusted, stable parent.
// It is not a defence against a hostile writer racing the subsequent operation.
func sameOwnedPath(path string, owned os.FileInfo) bool {
	info, err := fsidentity.Lstat(path)
	return err == nil && owned != nil && os.SameFile(info, owned) && info.Mode()&os.ModeSymlink == 0
}

// CreateFile publishes one fully signed laboratory archive exclusively.
// Result.Published marks the commit point; Durable is true only after parent
// sync succeeds. A non-nil error after publication must not be retried blindly.
func CreateFile(ctx context.Context, path string, plan *Plan, sp SealParams, signer *Signer) (Result, error) {
	return createFileWithSync(ctx, path, plan, sp, signer, syncDirectory)
}

func createFileWithSync(ctx context.Context, path string, plan *Plan, sp SealParams, signer *Signer, syncParent func(string) error) (res Result, err error) {
	return createFileWithHooks(ctx, path, plan, sp, signer, syncParent, nil)
}

func createFileWithHooks(ctx context.Context, path string, plan *Plan, sp SealParams, signer *Signer, syncParent func(string) error, beforePublish func(string) error) (res Result, err error) {
	if ctx == nil || plan == nil || syncParent == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || !ValidComponent(filepath.Base(path)) || strings.HasPrefix(filepath.Base(path), ".eva-") {
		return res, ErrStage
	}
	if ctx.Err() != nil {
		return res, ErrCancelled
	}
	dir := filepath.Dir(path)
	if _, err := fsidentity.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return res, ErrStage
	}
	plan, valid := plan.snapshotForWrite()
	if !valid || signer == nil || signer.sk == nil || sp.Limiter == nil {
		return res, ErrSource
	}
	// Upper bound uses the maximum permitted Core, not a guessed credential size.
	_, release, e := extractionCapacity.Try(ctx, dir, space.Demand{StagingBytes: plan.Bytes(credential.MaxHeaderBytes), OverheadBytes: 4096, MarginBytes: 16 << 20})
	if e != nil {
		if ctx.Err() != nil {
			return res, ErrCancelled
		}
		return res, ErrStage
	}
	defer release()
	// Unsupported directory durability fails before creating a temporary archive.
	if e = syncDirectory(dir); e != nil {
		return res, errors.Join(ErrStage, e)
	}
	var r [16]byte
	if _, e = rand.Read(r[:]); e != nil {
		return res, ErrStage
	}
	tmp := filepath.Join(dir, ".eva-nx2-write-"+hex.EncodeToString(r[:]))
	f, e := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if e != nil {
		return res, ErrStage
	}
	owned, e := f.Stat()
	if e != nil {
		_ = f.Close()
		res.Residue = tmp
		return res, ErrStage
	}
	defer func() {
		if res.Published {
			return
		}
		if !sameOwnedPath(tmp, owned) {
			res.Residue = tmp
			err = errors.Join(err, ErrStage)
			return
		}
		if e := os.Remove(tmp); e != nil {
			res.Residue = tmp
			err = errors.Join(err, ErrStage, e)
		}
	}()
	res, err = Write(ctx, f, plan, sp, signer)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return res, err
	}
	st, e := fsidentity.Lstat(tmp)
	if e != nil || !st.Mode().IsRegular() || !os.SameFile(st, owned) || uint64(st.Size()) != res.Bytes {
		return res, ErrStage
	}
	if ctx.Err() != nil {
		return res, ErrCancelled
	}
	if beforePublish != nil {
		if e = beforePublish(tmp); e != nil {
			return res, e
		}
	}
	if ctx.Err() != nil {
		return res, ErrCancelled
	}
	if !sameOwnedPath(tmp, owned) {
		return res, ErrStage
	}
	if e = renameNoReplace(tmp, path); e != nil {
		return res, errors.Join(ErrStage, e)
	}
	res.Published = true
	if e = syncParent(dir); e != nil {
		return res, errors.Join(ErrStage, e)
	}
	res.Durable = true
	return res, nil
}

// Residue is one entry found by RecoveryInventory.
type Residue struct {
	Path      string
	Kind      string // "stage" (unpublished extraction) or "write" (unpublished archive)
	JournalID string // hex operation ID for stage residue; empty for write residue
}

// RecoveryInventory lists NX2 residue in dir. It is READ-ONLY: following the
// GUARDIAN recovery policy it never deletes anything; the owner decides after
// reviewing the inventory and the journal (specification §11.6).
func RecoveryInventory(dir string) ([]Residue, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Residue
	for _, e := range es {
		n := e.Name()
		switch {
		case strings.HasPrefix(n, StagePrefix) && e.IsDir():
			out = append(out, Residue{Path: filepath.Join(dir, n), Kind: "stage", JournalID: strings.TrimPrefix(n, StagePrefix)})
		case strings.HasPrefix(n, ".eva-nx2-write-") && e.Type().IsRegular():
			out = append(out, Residue{Path: filepath.Join(dir, n), Kind: "write"})
		}
	}
	return out, nil
}
