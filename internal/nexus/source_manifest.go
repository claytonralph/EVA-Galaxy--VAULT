package nexus

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

// LabContentManifest reads selected regular files and returns their logical
// content digests in plan order. The metadata is private. This operation is
// read-only, not a byte snapshot or archive writer. A later content reader
// must independently verify these digests and exact lengths before publication.
// Trusted, stable source paths are required; blocking OS reads are not preempted.
func (p *LabSourcePlan) LabContentManifest(ctx context.Context) ([]ContentEntry, error) {
	if err := p.Recheck(ctx); err != nil {
		return nil, err
	}
	entries := make([]ContentEntry, 0, len(p.entries))
	for i, e := range p.entries {
		if ctx.Err() != nil {
			return nil, errManifest
		}
		entry := ContentEntry{PlannedEntry: e}
		if !e.Directory {
			var err error
			entry.Digest, err = p.digestLabSource(ctx, i)
			if err != nil {
				return nil, err
			}
		}
		entries = append(entries, entry)
	}
	if err := p.Recheck(ctx); err != nil {
		return nil, err
	}
	if _, err := NewLabContentCheck(ctx, entries, RestoreBudget{Entries: 4096, TotalBytes: 64 << 20, FileBytes: 64 << 20}); err != nil {
		return nil, err
	}
	return entries, nil
}

func (p *LabSourcePlan) digestLabSource(ctx context.Context, i int) (digest [32]byte, err error) {
	e := p.entries[i]
	info, err := labSourceInfo(p.root, e.Entry)
	if err != nil || !sameLabSource(p.info[i], info) {
		return digest, errManifest
	}
	f, err := os.Open(filepath.Join(p.root, filepath.FromSlash(e.Path)))
	if err != nil {
		return digest, errManifest
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			digest, err = [32]byte{}, errManifest
		}
	}()
	info, err = f.Stat()
	if err != nil || !sameLabSource(p.info[i], info) {
		return digest, errManifest
	}
	r := bounded.Reader{Context: ctx, Source: f}
	h := sha256.New()
	n, err := io.CopyN(h, r, int64(e.Bytes))
	if err != nil || uint64(n) != e.Bytes {
		return digest, errManifest
	}
	var tail [1]byte
	if n, err := r.Read(tail[:]); n != 0 || err != io.EOF {
		return digest, errManifest
	}
	info, err = f.Stat()
	if err != nil || !sameLabSource(p.info[i], info) || ctx.Err() != nil {
		return digest, errManifest
	}
	copy(digest[:], h.Sum(nil))
	return digest, nil
}
