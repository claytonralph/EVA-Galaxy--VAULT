//go:build !linux && !darwin && !windows

package monolith

import "os"

func acquireRecoveryLock(f *os.File) error { return ErrPublishUnsupported }
