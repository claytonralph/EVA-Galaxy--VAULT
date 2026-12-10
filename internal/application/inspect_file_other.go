//go:build !linux && !darwin && !windows

package application

import "os"

// Preserve the existing stable-path contract until native handle-based
// identity and change-time checks are qualified on the remaining platforms.
func openInspectionFile(path string, _ os.FileInfo) (*os.File, error) { return os.Open(path) }
func sameInspectionChangeStamp(a, b os.FileInfo) bool                 { return true }
