//go:build linux || darwin

package monolith

import (
	"golang.org/x/sys/unix"
	"os"
)

func acquireRecoveryLock(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
