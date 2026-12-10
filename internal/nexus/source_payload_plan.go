package nexus

import (
	"context"
	"path/filepath"
)

// ReadLabPayload collects the exact bounded logical bytes of an existing plan
// in manifest order, independently checking the supplied private digests.
// A trusted caller owns the plan and immutable manifest, the operation budget,
// and stable source paths. This is a laboratory in-memory operation, not a
// snapshot, streaming implementation or credential-authorised archive API.
// Successful output is private; the caller must protect it and clear it when
// no longer needed. Clearing is not a guaranteed memory-erasure operation.
func (p *LabSourcePlan) ReadLabPayload(ctx context.Context, entries []ContentEntry, budget RestoreBudget) ([]byte, error) {
	if p == nil || len(entries) != len(p.entries) || len(entries) > 4096 || p.Recheck(ctx) != nil {
		return nil, errSourcePayload
	}
	budget.Entries = min(budget.Entries, 4096)
	budget.TotalBytes = min(budget.TotalBytes, 64<<20)
	budget.FileBytes = min(budget.FileBytes, 64<<20)
	if _, err := NewLabContentCheck(ctx, entries, budget); err != nil {
		return nil, errSourcePayload
	}
	var total uint64
	for i, entry := range entries {
		if ctx.Err() != nil || entry.PlannedEntry != p.entries[i] {
			return nil, errSourcePayload
		}
		total += entry.Bytes
	}
	out := make([]byte, int(total))
	complete := false
	defer func() {
		if !complete {
			clear(out)
		}
	}()
	offset := 0
	for i, entry := range entries {
		if ctx.Err() != nil {
			return nil, errSourcePayload
		}
		if entry.Directory {
			continue
		}
		if info, err := labSourceInfo(p.root, entry.Entry); err != nil || !matchesPayloadInfo(p.info[i], info) {
			return nil, errSourcePayload
		}
		end := offset + int(entry.Bytes)
		if err := readVerifiedLabFile(ctx, filepath.Join(p.root, filepath.FromSlash(entry.Path)), p.info[i], entry.Digest, out[offset:end]); err != nil {
			return nil, errSourcePayload
		}
		offset = end
	}
	if p.Recheck(ctx) != nil || offset != len(out) {
		return nil, errSourcePayload
	}
	complete = true
	return out, nil
}
