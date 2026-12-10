package nexus

import "os"

// captureLabSourceInfo observes identity via a read-only open handle rather
// than retaining a path-based Lstat result. On Windows, path-based FileInfo
// can defer identity resolution until SameFile, after the path has changed.
// This helper still requires trusted, stable parent paths; it is not a
// race-free no-follow open and does not qualify every reparse-point type.
func captureLabSourceInfo(path string, directory bool) (os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil || !labSourceType(before, directory) {
		return nil, errManifest
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errManifest
	}
	observed, statErr := f.Stat()
	closeErr := f.Close()
	if statErr != nil || closeErr != nil || !labSourceType(observed, directory) || !sameLabSource(before, observed) {
		return nil, errManifest
	}
	current, err := os.Lstat(path)
	if err != nil || !labSourceType(current, directory) || !sameLabSource(observed, current) {
		return nil, errManifest
	}
	return observed, nil
}

func labSourceType(info os.FileInfo, directory bool) bool {
	if info == nil || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if directory {
		return info.IsDir()
	}
	return info.Mode().IsRegular()
}
