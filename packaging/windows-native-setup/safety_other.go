//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func safeEntry(p string) error {
	f, e := os.Lstat(p)
	if e != nil {
		return e
	}
	if f.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("symlink refused: %s", p)
	}
	return nil
}
func safePath(p string) error {
	for {
		if e := safeEntry(p); e != nil {
			return e
		}
		q := filepath.Dir(p)
		if q == p {
			return nil
		}
		p = q
	}
}
