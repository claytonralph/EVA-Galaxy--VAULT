//go:build go1.27

package nexus2

import (
	"context"
	"crypto/sha256"
	"errors"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/research/monolith"
	"os"
	"path/filepath"
)

func GuardianFingerprint(cat *Catalogue) (monolith.TreeFingerprint, error) {
	if cat == nil || !cat.Validate() {
		return monolith.TreeFingerprint{}, ErrContent
	}
	entries := make([]monolith.VerifiedTreeEntry, len(cat.Entries))
	for i, e := range cat.Entries {
		entries[i] = monolith.VerifiedTreeEntry{Path: e.Path, Kind: e.Kind, Size: e.Size, Digest: e.Digest}
	}
	return monolith.FingerprintVerifiedEntries(entries, ValidPath)
}

// GuardianArchiveBinding derives an identifier only from a successfully pinned
// public inspection, not caller-fabricated exported fields. Full credential
// and content verification is additionally required before using this binding.
func GuardianArchiveBinding(ins *Inspection) (out [32]byte, err error) {
	v, ok := ins.snapshot()
	if !ok {
		return out, ErrPublic
	}
	h := sha256.New()
	h.Write([]byte("EVA-GUARDIAN-NX2-ARCHIVE-1\x00"))
	h.Write(v.HH[:])
	h.Write(v.StreamDigest[:])
	h.Write(v.Trailer)
	copy(out[:], h.Sum(nil))
	return out, nil
}

// OpenGuardianSession opens the native recovery session for a dedicated private
// workspace. It uses the same fail-closed directory sync as normal extraction.
func OpenGuardianSession(parent string, keys ...[32]byte) (*monolith.RecoverySession, error) {
	if !NoReplaceAtomic {
		return nil, ErrStage
	}
	return monolith.OpenNX2RecoverySession(parent, syncDirectory, keys...)
}

// ExtractFileGuardian is the existing NX2 authenticated extraction pipeline
// with GUARDIAN VII persistent accounting and pre-publication readback. The
// dedicated private parent requirement remains mandatory. Unsupported native
// recovery platforms fail closed; this API never falls back to weaker recovery.
func ExtractFileGuardian(ctx context.Context, archive, parent, name string, pinned []byte, open Opener, codec Codec, limits Limits, keys ...[32]byte) (ExtractResult, monolith.RecoveryStatus, error) {
	return extractFileGuardian(ctx, archive, parent, name, pinned, open, codec, limits, (*FSStage).Publish, keys...)
}
func extractFileGuardian(ctx context.Context, archive, parent, name string, pinned []byte, open Opener, codec Codec, limits Limits, publish func(*FSStage) error, keys ...[32]byte) (res ExtractResult, status monolith.RecoveryStatus, err error) {
	if ctx == nil || open == nil || publish == nil || !NoReplaceAtomic {
		return res, status, ErrStage
	}
	s, e := OpenGuardianSession(parent, keys...)
	if e != nil {
		return res, status, e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	err = s.RunNX2Extraction(ctx, name, ValidPath, CollisionKey, func(j *resource.LifecycleJournal, begin func(resource.JournalID, uint64) error, prepare func(monolith.TreeFingerprint, [32]byte) error) (bool, error) {
		var fp monolith.TreeFingerprint
		var binding [32]byte
		var runErr error
		res, runErr = extractFileWithRecoveryHooks(ctx, archive, parent, name, pinned, func(ins *Inspection) (Keys, error) {
			var e error
			binding, e = GuardianArchiveBinding(ins)
			if e != nil {
				return Keys{}, e
			}
			return open(ins)
		}, codec, limits, j, func(stage *FSStage) error {
			if e := prepare(fp, binding); e != nil {
				return e
			}
			return publish(stage)
		}, syncDirectory, NewFSStage, func(id resource.JournalID, charge uint64, cat *Catalogue) error {
			var e error
			fp, e = GuardianFingerprint(cat)
			if e != nil {
				return e
			}
			return begin(id, charge)
		})
		return res.Published, runErr
	})
	status, e = s.Status()
	err = errors.Join(err, e)
	return
}

// OpenExistingGuardian never initialises a journal in an unrelated directory.
// This is an owner-only API for an existing private laboratory workspace.
func OpenExistingGuardian(parent string, keys ...[32]byte) (*monolith.RecoverySession, error) {
	if !NoReplaceAtomic || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return nil, ErrStage
	}
	for _, n := range []string{".eva-recovery.lock", ".eva-nx2-recovery.vj01"} {
		i, e := os.Lstat(filepath.Join(parent, n))
		if e != nil || !i.Mode().IsRegular() {
			return nil, ErrStage
		}
	}
	return monolith.OpenNX2RecoverySession(parent, syncDirectory, keys...)
}
