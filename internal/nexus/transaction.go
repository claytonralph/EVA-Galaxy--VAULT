package nexus

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// LabTreePublication reports the commit point independently of cleanup.
// A nonempty Residue identifies an unpublished staging tree needing attention.
type LabTreePublication struct {
	Published bool
	Directory string
	Residue   string
}

var labTreeCommit sync.Mutex

// PublishLabTree stages and verifies all content before a same-parent rename.
// The parent MUST be private, stable and exclusively controlled by this process.
// The lock serialises this package's commits, not external filesystem writers.
// The no-replacement property is conditional on that ownership assumption.
// This is not a portable atomic no-replace OS primitive or crash recovery.
// Metadata and logical content must already be independently authenticated.
func PublishLabTree(ctx context.Context, parent, name string, metadata, source io.Reader, budget RestoreBudget) (result LabTreePublication, err error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(parent) || metadata == nil || source == nil || !validComponent(name) || strings.Contains(name, "/") || strings.HasPrefix(strings.ToLower(name), ".eva-tree-") {
		return result, errManifest
	}
	initial, e := captureLabParentInfo(parent)
	if e != nil || !initial.IsDir() || initial.Mode()&os.ModeSymlink != 0 {
		return result, errManifest
	}
	stable := func() bool {
		now, e := captureLabParentInfo(parent)
		return e == nil && now.IsDir() && now.Mode()&os.ModeSymlink == 0 && os.SameFile(initial, now)
	}
	destination := filepath.Join(parent, name)
	absent := func() bool { _, e := os.Lstat(destination); return errors.Is(e, os.ErrNotExist) }
	if !absent() {
		return result, errManifest
	}
	stage, e := StageLabRestore(ctx, parent, metadata, source, budget)
	if e != nil {
		result.Residue = stage.Residue
		return result, e
	}
	defer func() {
		if !result.Published {
			if !stable() {
				result.Residue = stage.Directory
				err = errors.Join(err, errManifest)
				return
			}
			if e := os.RemoveAll(stage.Directory); e != nil {
				result.Residue = stage.Directory
				err = errors.Join(err, e)
			}
		}
	}()
	labTreeCommit.Lock()
	defer labTreeCommit.Unlock()
	if ctx.Err() != nil || !stable() || !absent() {
		return result, errManifest
	}
	if e := os.Rename(stage.Directory, destination); e != nil {
		return result, e
	}
	result.Published = true
	result.Directory = destination
	return result, nil
}
