package nexus

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

// Laboratory caps, not public archive format limits.
const (
	MaxLabStageBytes   = 64 << 20
	MaxLabStageEntries = 4096
)

// LabStaging distinguishes a completely verified staging directory from
// failed cleanup residue. Neither grants authority to publish an archive.
// A successful caller owns the staging directory and its subsequent cleanup.
type LabStaging struct {
	Directory string
	Residue   string
}

// StageLabRestore decodes an existing NMX2 laboratory manifest, admits the
// complete plan and verifies the logical bytes while writing an exclusive
// temporary directory. No final destination is created or replaced.
// The caller must supply independently authenticated immutable metadata and
// content in manifest order, and a stable private parent under exclusive
// control (including inherited Windows ACLs). This is not safe for a hostile
// parent, not an archive opener, and not crash recovery or secure deletion.
// Blocking readers require caller-managed deadlines. Failure cleanup can fail.
func StageLabRestore(ctx context.Context, parent string, metadata, source io.Reader, budget RestoreBudget) (result LabStaging, err error) {
	if ctx == nil || ctx.Err() != nil || metadata == nil || source == nil || !filepath.IsAbs(parent) {
		return result, errManifest
	}
	budget.Entries = min(budget.Entries, MaxLabStageEntries)
	budget.TotalBytes = min(budget.TotalBytes, MaxLabStageBytes)
	budget.FileBytes = min(budget.FileBytes, MaxLabStageBytes)
	entries, e := DecodeLabContentManifest(ctx, metadata, budget)
	if e != nil {
		return result, e
	}
	declared := make([]PlannedEntry, len(entries))
	for i, entry := range entries {
		declared[i] = entry.PlannedEntry
	}
	plan, e := PlanLabRestore(ctx, declared, budget)
	if e != nil {
		return result, e
	}
	info, e := captureLabParentInfo(parent)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || ctx.Err() != nil {
		return result, errManifest
	}
	dir, e := os.MkdirTemp(parent, ".eva-tree-*")
	if e != nil {
		return result, e
	}
	stable := func() bool { now, e := captureLabParentInfo(parent); return e == nil && os.SameFile(info, now) }
	defer func() {
		if result.Directory == "" {
			if !stable() {
				result.Residue = dir
				err = errors.Join(err, errManifest)
				return
			}
			if e := os.RemoveAll(dir); e != nil {
				result.Residue = dir
				err = errors.Join(err, e)
			}
		}
	}()
	for _, entry := range plan {
		if ctx.Err() != nil {
			return result, errManifest
		}
		if entry.Directory {
			if e := os.Mkdir(filepath.Join(dir, filepath.FromSlash(entry.Path)), 0700); e != nil {
				return result, e
			}
		}
	}
	r := bounded.Reader{Context: ctx, Source: source}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return result, errManifest
		}
		if entry.Directory {
			continue
		}
		if e := stageLabFile(dir, r, entry); e != nil {
			return result, e
		}
	}
	var tail [1]byte
	if n, e := r.Read(tail[:]); n != 0 || e != io.EOF || ctx.Err() != nil || !stable() {
		return result, errManifest
	}
	result.Directory = dir
	return result, nil
}

func stageLabFile(dir string, source io.Reader, entry ContentEntry) (err error) {
	f, err := os.OpenFile(filepath.Join(dir, filepath.FromSlash(entry.Path)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	h := sha256.New()
	n, err := io.CopyN(io.MultiWriter(f, h), source, int64(entry.Bytes))
	if err != nil || uint64(n) != entry.Bytes {
		return errManifest
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	if digest != entry.Digest {
		return errManifest
	}
	return f.Sync()
}
