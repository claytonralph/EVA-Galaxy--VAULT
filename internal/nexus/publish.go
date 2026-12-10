package nexus

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// LabPublication describes the commit point separately from cleanup failure.
// A nonempty Residue is a staging path requiring operator attention.
type LabPublication struct {
	Published bool
	Residue   string
}

// PublishLabSingleFile is a laboratory single-file publication primitive, not
// an archive extractor. The caller must supply separately authenticated metadata
// and content, and an existing private directory under exclusive control.
// Directory identity must remain stable throughout the operation. Hard links
// must be supported; no replacement or copy fallback is attempted. Publication
// is not crash-durable and does not provide whole-archive atomicity.
func PublishLabSingleFile(ctx context.Context, dir string, source io.Reader, entry ContentEntry, budget RestoreBudget) (result LabPublication, err error) {
	if ctx == nil || ctx.Err() != nil || source == nil || !filepath.IsAbs(dir) || entry.Directory || strings.Contains(entry.Path, "/") {
		return result, errManifest
	}
	if _, e := NewLabContentCheck(ctx, []ContentEntry{entry}, budget); e != nil {
		return result, e
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return result, errManifest
	}
	stage, e := os.CreateTemp(dir, ".eva-stage-*")
	if e != nil {
		return result, e
	}
	closed := false
	defer func() {
		if !closed {
			err = errors.Join(err, stage.Close())
		}
		if e := os.Remove(stage.Name()); e != nil {
			result.Residue = stage.Name()
			err = errors.Join(err, e)
		}
	}()
	if _, e := VerifyLabRestoreContent(ctx, io.TeeReader(source, stage), []ContentEntry{entry}, budget); e != nil {
		return result, e
	}
	if e := stage.Sync(); e != nil {
		return result, e
	}
	e = stage.Close()
	closed = true
	if e != nil {
		return result, e
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	// Link is the exclusive commit point. Cancellation after this point cannot
	// roll back publication. Existing destination entries remain untouched.
	if e := os.Link(stage.Name(), filepath.Join(dir, entry.Path)); e != nil {
		return result, e
	}
	result.Published = true
	return result, nil
}
