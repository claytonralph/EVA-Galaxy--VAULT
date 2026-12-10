//go:build go1.27 && darwin

package nexus2

import "golang.org/x/sys/unix"

// Laboratory candidate. Native durability qualification remains open.
func renameNoReplace(old, new string) error { return unix.RenamexNp(old, new, unix.RENAME_EXCL) }

const NoReplaceAtomic = true
