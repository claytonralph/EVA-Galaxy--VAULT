package monolith

// GUARDIAN VI: synthetic publication laboratory, not production extraction.
import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

var ErrPublish = errors.New("monolith lab: publication failed or uncertain")
var ErrPublishUnsupported = errors.New("monolith lab: native no-replace publication unavailable")

// PublicationResult distinguishes successful rename from confirmed directory
// sync and accounting. Never retry blindly after Published or Retained.
// A published tree belongs to the caller, not to the scratch cleanup routine.
type PublicationResult struct {
	Summary                              Summary
	Published, DirectorySynced, Retained bool
	Destination, ResidueHint             string
}

type publicationOps struct {
	rename func(*os.File, string, string) error
	sync   func(*os.File) error
}

// PublishSynthetic accepts only synthetic fixtures in the isolated lab. Stable
// local filesystem and exclusively controlled parent/journal are required.
// No replace fallback, automatic recovery, or operational credential path.
func (l *DiskLab) PublishSynthetic(ctx context.Context, id resource.JournalID, charge uint64, parent, destination string, r io.Reader, hh [32]byte, wire Limits, lim LogicalLimits, open OpenFrame, decode DecodeChunk) (PublicationResult, error) {
	if !nativePublishSupported {
		return PublicationResult{}, ErrPublishUnsupported
	}
	return l.publish(ctx, id, charge, parent, destination, r, hh, wire, lim, open, decode, publicationOps{nativeRenameExclusive, (*os.File).Sync})
}

func (l *DiskLab) publish(ctx context.Context, id resource.JournalID, charge uint64, parent, destination string, r io.Reader, hh [32]byte, wire Limits, lim LogicalLimits, open OpenFrame, decode DecodeChunk, ops publicationOps) (PublicationResult, error) {
	return l.publishNamed(ctx, id, charge, parent, destination, r, hh, wire, lim, open, decode, ops, "", nil)
}

func (l *DiskLab) publishNamed(ctx context.Context, id resource.JournalID, charge uint64, parent, destination string, r io.Reader, hh [32]byte, wire Limits, lim LogicalLimits, open OpenFrame, decode DecodeChunk, ops publicationOps, stageName string, prepare func(*diskStage) error) (result PublicationResult, err error) {
	if l == nil || l.journal == nil || ctx == nil || charge == 0 || charge < lim.TotalBytes || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || !validPath(destination) || strings.Contains(destination, "/") || strings.HasPrefix(fold(destination), ".eva-") || ops.rename == nil || ops.sync == nil {
		return result, ErrPublish
	}
	if e := ctx.Err(); e != nil {
		return result, e
	}
	if !l.mu.TryLock() {
		return result, resource.ErrAdmission
	}
	defer l.mu.Unlock()
	snap, e := l.journal.Snapshot()
	if e != nil || snap.Pending != 0 || snap.Retained != 0 || snap.DiskBytes != 0 {
		return result, resource.ErrJournal
	}
	if e = l.journal.Begin(id, charge); e != nil {
		return result, e
	}
	s, e := newNamedDiskStage(ctx, parent, lim, stageName)
	var summary Summary
	if e == nil {
		summary, e = ValidateContent(ctx, r, hh, wire, lim, open, decode, s)
	}
	if e == nil {
		e = s.verify()
	}
	if e == nil {
		e = s.publishVerified(destination, ops, &result, prepare)
	}
	var cleanup error
	if s != nil && !result.Published {
		cleanup = s.Abort()
		if cleanup != nil {
			result.ResidueHint = filepath.Join(parent, s.name)
		}
	}
	// Once rename succeeds, never delete the published tree, even if a later
	// sync, close or journal operation fails. Cancellation after the commit
	// point does not change successful publication to a cancelled operation.
	result.Retained = cleanup != nil || (result.Published && e != nil)
	finish := l.journal.Finish(id, !result.Retained)
	if finish != nil {
		result.Retained = true
	}
	if !result.Published {
		e = errors.Join(e, ctx.Err())
	}
	err = errors.Join(e, cleanup, finish)
	if err == nil && result.Published {
		result.Summary = summary
	}
	return
}

func (s *diskStage) publishVerified(destination string, ops publicationOps, result *PublicationResult, prepare func(*diskStage) error) (err error) {
	if e := s.ready(); e != nil {
		return e
	}
	if e := s.inventory(); e != nil {
		return e
	}
	// Sync child directories bottom-up, then the stage root and parent. File
	// contents were synced in EndFile. Sync support is mandatory, no fallback.
	for i := len(s.order) - 1; i >= 0; i-- {
		p := s.order[i]
		if s.entries[p].info.IsDir() {
			if e := syncRootDir(s.root, filepath.FromSlash(p), ops); e != nil {
				return e
			}
		}
	}
	if e := syncRootDir(s.root, ".", ops); e != nil {
		return e
	}
	p, e := s.parent.Open(".")
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	if e = ops.sync(p); e != nil {
		return e
	}
	if e = s.inventory(); e != nil {
		return e
	}
	if e = s.ctx.Err(); e != nil {
		return e
	}
	if prepare != nil {
		if e = prepare(s); e != nil {
			return e
		}
		if e = s.ctx.Err(); e != nil {
			return e
		}
		if e = s.inventory(); e != nil {
			return e
		}
	}
	// The native exclusive rename is the commit point. Never replace a target,
	// including an empty directory or a dangling symlink.
	if e = ops.rename(p, s.name, destination); e != nil {
		return errors.Join(ErrPublish, e)
	}
	result.Published = true
	result.Destination = filepath.Join(s.parent.Name(), destination)
	s.cleaned = true // disarm scratch deletion, including on post-rename failure
	defer func() { err = errors.Join(err, s.root.Close(), s.parent.Close()) }()
	observed, e := s.parent.Lstat(destination)
	if e != nil || !os.SameFile(observed, s.identity) {
		return ErrPublish
	}
	if e = ops.sync(p); e != nil {
		return errors.Join(ErrPublish, e)
	}
	result.DirectorySynced = true
	return nil
}
func syncRootDir(root *os.Root, path string, ops publicationOps) error {
	f, e := root.Open(path)
	if e != nil {
		return e
	}
	return errors.Join(ops.sync(f), f.Close())
}
