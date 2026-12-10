//go:build linux

package application

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Classify a leaf without opening it for I/O, then reopen the held descriptor.
// Requires trusted procfs and mount namespace; ancestor aliases remain allowed.
func openInspectionFile(path string, initial os.FileInfo) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrInspection
	}
	node := os.NewFile(uintptr(fd), path)
	defer node.Close()
	info, err := node.Stat()
	if err != nil || !sameInspectionFile(initial, info) {
		return nil, ErrInspection
	}
	f, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return nil, ErrInspection
	}
	return f, nil // caller rechecks identity before reading
}

func sameInspectionChangeStamp(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Ctim == y.Ctim && x.Nlink == y.Nlink
}
