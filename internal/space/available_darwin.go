package space

import "syscall"

func availableBytes(parent string) (uint64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(parent, &s); err != nil {
		return 0, ErrObservation
	}
	return blocksToBytes(s.Bavail, uint64(s.Bsize))
}
