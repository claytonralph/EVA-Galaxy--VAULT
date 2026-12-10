//go:build go1.27 && linux

package nexus2

import "golang.org/x/sys/unix"

// renameNoReplace is an atomic no-replace rename (Linux renameat2
// RENAME_NOREPLACE). It fails with EEXIST if new exists, so a concurrent
// creator of the destination can never be overwritten.
func renameNoReplace(old, new string) error {
	return unix.Renameat2(unix.AT_FDCWD, old, unix.AT_FDCWD, new, unix.RENAME_NOREPLACE)
}

// NoReplaceAtomic reports whether publication uses an OS no-replace primitive.
const NoReplaceAtomic = true
