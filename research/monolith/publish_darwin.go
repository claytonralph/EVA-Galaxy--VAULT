package monolith

import (
	"golang.org/x/sys/unix"
	"os"
)

const nativePublishSupported = true

func nativeRenameExclusive(parent *os.File, from, to string) error {
	return unix.RenameatxNp(int(parent.Fd()), from, int(parent.Fd()), to, unix.RENAME_EXCL)
}
