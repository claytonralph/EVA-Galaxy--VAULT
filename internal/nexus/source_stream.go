package nexus

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

const LabStreamBufferBytes = 32 << 10

// StreamLabPayload is a bounded laboratory alternative to ReadLabPayload.
// The trusted sink must treat every byte as provisional until this function
// succeeds; it must discard partial output on any failure. No publication,
// credential authority or production-scale qualification is implied.
// The plan, manifest, and source paths must remain under trusted stable control.
func (p *LabSourcePlan) StreamLabPayload(ctx context.Context, entries []ContentEntry, budget RestoreBudget, dst io.Writer) error {
	if p == nil || dst == nil || len(entries) != len(p.entries) || len(entries) > 4096 || p.Recheck(ctx) != nil {
		return errSourcePayload
	}
	budget.Entries = min(budget.Entries, 4096)
	budget.TotalBytes = min(budget.TotalBytes, 64<<20)
	budget.FileBytes = min(budget.FileBytes, 64<<20)
	if _, err := NewLabContentCheck(ctx, entries, budget); err != nil {
		return errSourcePayload
	}
	for i, e := range entries {
		if ctx.Err() != nil || e.PlannedEntry != p.entries[i] {
			return errSourcePayload
		}
	}
	buf := make([]byte, LabStreamBufferBytes)
	defer clear(buf)
	for i, e := range entries {
		if ctx.Err() != nil {
			return errSourcePayload
		}
		if e.Directory {
			continue
		}
		info, err := labSourceInfo(p.root, e.Entry)
		if err != nil || !matchesPayloadInfo(p.info[i], info) {
			return errSourcePayload
		}
		if err := streamLabFile(ctx, filepath.Join(p.root, filepath.FromSlash(e.Path)), p.info[i], e, dst, buf); err != nil {
			return err
		}
	}
	if p.Recheck(ctx) != nil {
		return errSourcePayload
	}
	return nil
}

func streamLabFile(ctx context.Context, path string, expected os.FileInfo, e ContentEntry, dst io.Writer, buf []byte) (err error) {
	before, err := os.Lstat(path)
	if err != nil || !matchesPayloadInfo(expected, before) || uint64(before.Size()) != e.Bytes {
		return errSourcePayload
	}
	f, err := os.Open(path)
	if err != nil {
		return errSourcePayload
	}
	defer func() {
		if f.Close() != nil {
			err = errSourcePayload
		}
	}()
	opened, err := f.Stat()
	if err != nil || !matchesPayloadInfo(expected, opened) {
		return errSourcePayload
	}
	r := &bounded.Reader{Context: ctx, Source: f}
	h := sha256.New()
	remaining := e.Bytes
	for remaining > 0 {
		n := int(min(remaining, uint64(len(buf))))
		chunk := buf[:n]
		if _, err := io.ReadFull(r, chunk); err != nil {
			return errSourcePayload
		}
		_, _ = h.Write(chunk)
		if ctx.Err() != nil {
			return errSourcePayload
		}
		wrote, err := dst.Write(chunk)
		if err != nil || wrote != n || ctx.Err() != nil {
			return errSourcePayload
		}
		remaining -= uint64(n)
	}
	var tail [1]byte
	if n, err := r.Read(tail[:]); n != 0 || err != io.EOF {
		return errSourcePayload
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	after, err := f.Stat()
	if err != nil || !matchesPayloadInfo(expected, after) || digest != e.Digest {
		return errSourcePayload
	}
	current, err := os.Lstat(path)
	if err != nil || !matchesPayloadInfo(expected, current) || ctx.Err() != nil {
		return errSourcePayload
	}
	return nil
}
