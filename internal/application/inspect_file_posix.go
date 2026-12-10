//go:build !windows

package application

import "os"

// Keep the XI.IV Unix admission and revalidation policy unchanged.
func openStableInspection(path string, maxBytes int64) (*os.File, int64, func() bool, error) {
	initial, err := os.Lstat(path)
	if err != nil || !initial.Mode().IsRegular() || initial.Size() <= 0 || initial.Size() > maxBytes {
		return nil, 0, nil, ErrInspection
	}
	f, err := openInspectionFile(path, initial)
	if err != nil {
		return nil, 0, nil, ErrInspection
	}
	before, err := f.Stat()
	if err != nil || !sameInspectionFile(initial, before) {
		f.Close()
		return nil, 0, nil, ErrInspection
	}
	unchanged := func() bool {
		after, err := f.Stat()
		if err != nil || !sameInspectionFile(before, after) {
			return false
		}
		current, err := os.Lstat(path)
		return err == nil && sameInspectionFile(before, current)
	}
	return f, before.Size(), unchanged, nil
}
