//go:build !linux && !darwin

package monolith

import "os"

const nativePublishSupported = false

func nativeRenameExclusive(parent *os.File, from, to string) error { return ErrPublishUnsupported }
