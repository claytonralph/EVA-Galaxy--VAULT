package space

import "syscall"

func availableBytes(parent string) (uint64, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(parent, &s); err != nil {
		return 0, ErrObservation
	}
	size := s.Frsize
	if size <= 0 {
		size = s.Bsize
	}
	if size <= 0 {
		return 0, ErrObservation
	}
	return blocksToBytes(uint64(s.Bavail), uint64(size))
}
