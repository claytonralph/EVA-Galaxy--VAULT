package monolith

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
)

// windowsRenameCandidate is a laboratory primitive only. Full publication stays
// disabled until held-handle and directory durability semantics are qualified.
// Requires an exclusively controlled stable parent; no copy or replace fallback.
func windowsRenameCandidate(parent *os.File, from, to string) error {
	if parent == nil || !validPath(from) || !validPath(to) || strings.Contains(from, "/") || strings.Contains(to, "/") || fold(from) == fold(to) {
		return ErrPublish
	}
	p := parent.Name()
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return ErrPublish
	}
	a, e := parent.Stat()
	if e != nil || !a.IsDir() {
		return ErrPublish
	}
	b, e := os.Lstat(p)
	if e != nil || !b.IsDir() || !os.SameFile(a, b) {
		return ErrPublish
	}
	src := filepath.Join(p, from)
	dst := filepath.Join(p, to)
	i, e := os.Lstat(src)
	if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
		return ErrPublish
	}
	x, e := windows.UTF16PtrFromString(src)
	if e != nil {
		return e
	}
	y, e := windows.UTF16PtrFromString(dst)
	if e != nil {
		return e
	}
	return windows.MoveFileEx(x, y, windows.MOVEFILE_WRITE_THROUGH)
}
