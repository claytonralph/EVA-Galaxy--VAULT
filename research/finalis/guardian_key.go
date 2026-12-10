//go:build go1.27 && nx2portable && finalis_lab

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/research/monolith"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
)

// Per-user local receipt key, never stored alongside transaction records.
// The owner must protect the configuration directory and back up the key.
// No protection against a compromised owner account or rollback is claimed.
func guardianKey(workspace string, create bool) (key [32]byte, err error) {
	base, e := os.UserConfigDir()
	if e != nil || !filepath.IsAbs(base) {
		return key, monolith.ErrRecovery
	}
	dir := filepath.Join(base, "EVA-GALAXY-VAULT", "guardian-v1")
	rel, e := filepath.Rel(workspace, dir)
	if e != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
		return key, monolith.ErrRecovery
	}
	if create {
		if e = os.MkdirAll(dir, 0700); e != nil {
			return key, e
		}
	}
	// Refuse aliases and non-private directories at the key store boundary.
	for _, d := range []string{filepath.Dir(dir), dir} {
		st, e := os.Lstat(d)
		if e != nil || !st.IsDir() || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
			return key, monolith.ErrRecovery
		}
	}
	// Also check resolved paths: a symlink in a configuration ancestor must
	// not put the key inside the untrusted transaction workspace.
	actualDir, e := filepath.EvalSymlinks(dir)
	if e != nil {
		return key, e
	}
	actualWorkspace, e := filepath.EvalSymlinks(workspace)
	if e != nil {
		return key, e
	}
	rel, e = filepath.Rel(actualWorkspace, actualDir)
	if e != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
		return key, monolith.ErrRecovery
	}
	path := filepath.Join(dir, "receipt.key")
	if _, e = os.Lstat(path); errors.Is(e, os.ErrNotExist) && create {
		var candidate [32]byte
		if _, e = rand.Read(candidate[:]); e != nil {
			return key, e
		}
		defer clear(candidate[:])
		// No-replace publication. A concurrent creator may have won; reopen only
		// after a successful publication or a genuine existing-file error.
		if e = nx.PublishFinalisLocal(path, candidate[:]); e != nil && !errors.Is(e, os.ErrExist) {
			return key, e
		}
	}
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() != 32 || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		return key, monolith.ErrRecovery
	}
	f, e := nx.OpenFinalisStream(path, 32)
	if e != nil {
		return key, e
	}
	opened, e := f.Stat()
	if e != nil || !os.SameFile(st, opened) {
		f.Close()
		return key, monolith.ErrRecovery
	}
	_, e = io.ReadFull(f, key[:])
	e = errors.Join(e, f.Close())
	if e != nil || key == ([32]byte{}) {
		clear(key[:])
		return key, monolith.ErrRecovery
	}
	return key, nil
}
func openAuthenticatedGuardian(parent string) (*monolith.RecoverySession, error) {
	key, e := guardianKey(parent, false)
	if e != nil {
		return nil, e
	}
	defer clear(key[:])
	return nx.OpenExistingGuardian(parent, key)
}
func extractAuthenticatedGuardian(ctx context.Context, archive, parent, name string, pinned []byte, open nx.Opener, codec nx.Codec, limits nx.Limits) (nx.ExtractResult, monolith.RecoveryStatus, error) {
	key, e := guardianKey(parent, true)
	if e != nil {
		return nx.ExtractResult{}, monolith.RecoveryStatus{}, e
	}
	defer clear(key[:])
	return nx.ExtractFileGuardian(ctx, archive, parent, name, pinned, open, codec, limits, key)
}
