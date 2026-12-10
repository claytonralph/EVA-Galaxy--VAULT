//go:build darwin

package application

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Do not follow the leaf or block opening a substituted FIFO. Darwin still
// has a classification/open race for devices and requires a trusted parent.
func openInspectionFile(path string, initial os.FileInfo) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrInspection
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !sameInspectionFile(initial, info) {
		f.Close()
		return nil, ErrInspection
	}
	return f, nil
}

func sameInspectionChangeStamp(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Ctimespec == y.Ctimespec && x.Nlink == y.Nlink
}
