//go:build !linux && !darwin && !windows

package main

import (
	"errors"
	"os"
)

func isReparse(os.FileInfo) bool { return true }
func nativeTarget() (string, string, error) {
	return "", "", errors.New("unsupported qualification platform")
}
