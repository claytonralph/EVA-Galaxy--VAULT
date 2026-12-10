//go:build go1.27 && windows

package nexus2

import (
	"errors"
	"os"
	"path/filepath"
)

// Reuse the local NTFS laboratory source policy. Ancestors are held until
// the leaf is opened; the file handle denies concurrent write/delete sharing.
// Native qualification remains mandatory.
func openArchiveInput(path string) (*os.File, error) {
	if path == "" {
		return nil, ErrPublic
	}
	abs, err := filepath.Abs(path)
	if err != nil || !ValidComponent(filepath.Base(abs)) {
		return nil, ErrPublic
	}
	chain, stamp, err := winSourceChain(filepath.Dir(abs))
	if err != nil {
		return nil, errors.Join(ErrPublic, err)
	}
	defer closeWinChain(chain)
	f, leaf, err := winOpenSource(abs, false, true)
	if err != nil {
		return nil, errors.Join(ErrPublic, err)
	}
	if leaf.volume != stamp.volume {
		f.Close()
		return nil, ErrPublic
	}
	return f, nil
}
