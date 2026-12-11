//go:build windows

package main

import (
	"fmt"
	"path/filepath"
	"syscall"
)

func safeEntry(p string) error {
	v, e := syscall.UTF16PtrFromString(p)
	if e != nil {
		return e
	}
	a, e := syscall.GetFileAttributes(v)
	if e != nil {
		return e
	}
	if a&0x400 != 0 {
		return fmt.Errorf("reparse point refused: %s", p)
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
