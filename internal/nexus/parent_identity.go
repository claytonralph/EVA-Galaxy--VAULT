package nexus

import "os"

// captureLabParentInfo observes a mutable output directory's identity using a
// read-only handle. Other admitted operations may change directory metadata;
// size and modification time are not identity attributes here. Source files
// retain their stricter metadata checks. A trusted stable parent and ancestor
// path is still required: this is not race-free traversal of hostile paths.
func captureLabParentInfo(path string) (os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil || !labSourceType(before, true) {
		return nil, errManifest
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errManifest
	}
	observed, statErr := f.Stat()
	closeErr := f.Close()
	if statErr != nil || closeErr != nil || !labSourceType(observed, true) || !os.SameFile(before, observed) {
		return nil, errManifest
	}
	current, err := os.Lstat(path)
	if err != nil || !labSourceType(current, true) || !os.SameFile(observed, current) {
		return nil, errManifest
	}
	return observed, nil
}
