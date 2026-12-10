//go:build go1.27 && nx2portable && finalis_lab && (linux || darwin || windows)

package nexus2

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// PublishFinalisLocal publishes a small custody/contact record without replacement.
// The parent must be an exclusively controlled stable local directory. A failure
// after rename leaves the published file intact, with durability unconfirmed.
func PublishFinalisLocal(path string, raw []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(raw) == 0 || len(raw) > 16384 {
		return ErrStage
	}
	parent := filepath.Dir(path)
	st, e := os.Lstat(parent)
	if e != nil || !st.IsDir() {
		return ErrStage
	}
	if e = syncDirectory(parent); e != nil {
		return e
	}
	f, e := os.CreateTemp(parent, ".eva-local-*")
	if e != nil {
		return e
	}
	name := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(name)
		}
	}()
	n, w := f.Write(raw)
	if w == nil && n != len(raw) {
		w = io.ErrShortWrite
	}
	if e = errors.Join(w, f.Sync(), f.Close()); e != nil {
		return e
	}
	if e = renameNoReplace(name, path); e != nil {
		return e
	}
	renamed = true
	return syncDirectory(parent)
}
