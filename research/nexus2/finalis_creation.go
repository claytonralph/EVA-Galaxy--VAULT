//go:build go1.27 && nx2portable && finalis_lab && (linux || darwin || windows)

package nexus2

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/research/monolith"
)

const creationPrefix = ".eva-nx2-write-"

// The existing GUARDIAN lock excludes cooperating creation/extraction/recovery
// operations. The workspace must be a stable, exclusively owner-controlled
// directory. Recovery never trusts a filename as evidence of authenticity.
func lockCreation(parent string) (*monolith.RecoverySession, error) {
	if !NoReplaceAtomic || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return nil, ErrStage
	}
	stInfo, e := os.Lstat(parent)
	if e != nil || !stInfo.IsDir() || (runtime.GOOS != "windows" && stInfo.Mode().Perm()&0077 != 0) {
		return nil, ErrStage
	}
	s, e := monolith.OpenNX2RecoverySession(parent, syncDirectory)
	if e != nil {
		return nil, e
	}
	st, e := s.Status()
	if e != nil || st.IntentPresent || st.Accounting.Pending != 0 || st.Accounting.Retained != 0 {
		return nil, errors.Join(ErrStage, e, s.Close())
	}
	return s, nil
}

func validCreationStage(name string) bool {
	id := strings.TrimPrefix(name, creationPrefix)
	b, e := hex.DecodeString(id)
	return strings.HasPrefix(name, creationPrefix) && e == nil && len(b) == 16 && hex.EncodeToString(b) == id
}

// FinalisCreationInventory reports only candidate names. It never deletes or
// promotes residue. An existing published archive may also be reverified.
func FinalisCreationInventory(parent, name string) (out []string, err error) {
	if !ValidComponent(name) || strings.HasPrefix(name, ".eva-") {
		return nil, ErrStage
	}
	s, e := lockCreation(parent)
	if e != nil {
		return nil, e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	es, e := os.ReadDir(parent)
	if e != nil {
		return nil, e
	}
	out = make([]string, 0)
	for _, x := range es {
		if validCreationStage(x.Name()) || x.Name() == name {
			i, e := x.Info()
			if e != nil || !i.Mode().IsRegular() {
				return nil, ErrStage
			}
			out = append(out, x.Name())
		}
	}
	return out, nil
}

// CreateFinalisArchive uses the same signed streaming writer and exclusive
// publication, now holding the GUARDIAN lock across the entire operation.
func CreateFinalisArchive(ctx context.Context, path string, plan *Plan, sp SealParams, signer *Signer) (Result, error) {
	return createFinalisArchive(ctx, path, plan, sp, signer, nil, syncDirectory)
}
func createFinalisArchive(ctx context.Context, path string, plan *Plan, sp SealParams, signer *Signer, before func(string) error, after func(string) error) (res Result, err error) {
	parent := filepath.Dir(path)
	s, e := lockCreation(parent)
	if e != nil {
		return res, e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	inv, e := RecoveryInventory(parent)
	if e != nil || len(inv) != 0 {
		return res, errors.Join(ErrStage, e)
	}
	return createFileWithHooks(ctx, path, plan, sp, signer, after, func(tmp string) error {
		if e := syncDirectory(parent); e != nil {
			return e
		}
		if before != nil {
			return before(tmp)
		}
		return nil
	})
}

type recoveryDiscard struct{}

func (recoveryDiscard) Directory(string) error         { return nil }
func (recoveryDiscard) BeginFile(string, uint64) error { return nil }
func (recoveryDiscard) Write([]byte) error             { return nil }
func (recoveryDiscard) EndFile() error                 { return nil }
func (recoveryDiscard) Abort() error                   { return nil }

// RecoverFinalisArchive only promotes a COMPLETE, independently pinned and
// fully decrypted archive, after explicit owner selection. No receipt or stage
// name proves the original intended content; review the verified archive. A
// partial archive is not resumable. Existing destinations are never replaced.
// An already published archive can be reverified and synced without renaming.
func RecoverFinalisArchive(ctx context.Context, parent, name, candidate string, owner bool, pinned []byte, open Opener, codec Codec, limits Limits) (res Result, sum Summary, err error) {
	if ctx == nil || !owner || open == nil || !ValidComponent(name) || strings.HasPrefix(name, ".eva-") || (candidate != name && !validCreationStage(candidate)) {
		return res, sum, ErrStage
	}
	s, e := lockCreation(parent)
	if e != nil {
		return res, sum, e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	path := filepath.Join(parent, candidate)
	dest := filepath.Join(parent, name)
	if candidate != name {
		if _, e = os.Lstat(dest); !errors.Is(e, os.ErrNotExist) {
			return res, sum, ErrStage
		}
	}
	f, e := OpenFinalisStream(path, FinalisMaxArchive)
	if e != nil {
		return res, sum, e
	}
	defer func() {
		if f != nil {
			err = errors.Join(err, f.Close())
		}
	}()
	owned, e := f.Stat()
	if e != nil {
		return res, sum, e
	}
	ins, e := Inspect(ctx, f, f.Size(), pinned)
	if e != nil {
		return res, sum, e
	}
	keys, e := open(ins)
	if e != nil {
		return res, sum, e
	}
	defer keys.Clear()
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return res, sum, e
	}
	sum, e = Extract(ctx, f, ins, keys, codec, func(cat *Catalogue) (Stage, error) {
		if (limits.MaxLogical != 0 && cat.Logical > limits.MaxLogical) || (limits.MaxEntries != 0 && len(cat.Entries) > limits.MaxEntries) {
			return nil, ErrStage
		}
		return recoveryDiscard{}, nil
	})
	if e != nil {
		return res, sum, e
	}
	unchanged := f.unchanged
	e = f.Close()
	f = nil
	if e != nil {
		return res, sum, e
	}
	if !sameOwnedPath(path, owned) {
		return res, sum, ErrStage
	}
	// Reopen for a write-capable flush (required on Windows). Do not write or
	// truncate. Identity and native metadata must still match the verified file.
	w, e := os.OpenFile(path, os.O_RDWR, 0)
	if e != nil {
		return res, sum, e
	}
	if !unchanged(w) || !sameOwnedPath(path, owned) {
		w.Close()
		return res, sum, ErrStage
	}
	e = w.Sync()
	if e == nil && !unchanged(w) {
		e = ErrStage
	}
	e = errors.Join(e, w.Close())
	if e != nil {
		return res, sum, e
	}
	if ctx.Err() != nil || !sameOwnedPath(path, owned) {
		return res, sum, ErrStage
	}
	res = Result{Header: ins.Header, HH: ins.HH, StreamDigest: ins.StreamDigest, Bytes: ins.Size}
	if candidate != name {
		if e = renameNoReplace(path, dest); e != nil {
			return res, sum, e
		}
	}
	res.Published = true
	if e = syncDirectory(parent); e != nil {
		return res, sum, e
	}
	res.Durable = true
	return res, sum, nil
}
