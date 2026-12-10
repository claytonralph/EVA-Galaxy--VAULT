//go:build !windows

package fsidentity

import "os"

func Lstat(path string) (os.FileInfo, error) { return os.Lstat(path) }
