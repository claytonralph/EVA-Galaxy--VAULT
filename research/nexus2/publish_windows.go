//go:build go1.27 && windows

package nexus2

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
)

// Only absolute local drive paths; UNC/device namespaces remain unsupported.
func extendedLocalPath(p string) (string, error) {
	v := filepath.VolumeName(p)
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(v) != 2 || v[1] != ':' || !((v[0] >= 'A' && v[0] <= 'Z') || (v[0] >= 'a' && v[0] <= 'z')) || strings.Contains(p[2:], ":") {
		return "", os.ErrInvalid
	}
	return `\\?\` + p, nil
}
func renameNoReplace(old, new string) error {
	a, err := extendedLocalPath(old)
	if err != nil {
		return err
	}
	b, err := extendedLocalPath(new)
	if err != nil {
		return err
	}
	x, err := windows.UTF16PtrFromString(a)
	if err != nil {
		return err
	}
	y, err := windows.UTF16PtrFromString(b)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(x, y, windows.MOVEFILE_WRITE_THROUGH)
}

const NoReplaceAtomic = true
