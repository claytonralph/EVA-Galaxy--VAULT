package nexus

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// LabSourcePlan is a read-only metadata snapshot of an explicit selection.
// The root and its ancestors must remain under trusted, stable control.
// This is not a filesystem sandbox or a content snapshot. No discovery,
// content reads, encryption, or writes are performed by this planner. File
// handles are opened read-only for identity observation and closed immediately.
type LabSourcePlan struct {
	root     string
	rootInfo os.FileInfo
	entries  []PlannedEntry
	info     []os.FileInfo
}

// PlanLabSources admits exactly the supplied paths in the portable NEXUS
// profile. Directory entries must be explicit, including each selected parent.
// Selection of a directory alone does not include its children.
func PlanLabSources(ctx context.Context, root string, selected []Entry, budget RestoreBudget) (*LabSourcePlan, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(root) || len(selected) == 0 || len(selected) > 4096 || uint64(len(selected)) > uint64(budget.Entries) || ValidateManifest(selected) != nil {
		return nil, errManifest
	}
	root = filepath.Clean(root)
	r, err := captureLabSourceInfo(root, true)
	if err != nil || !r.IsDir() || r.Mode()&os.ModeSymlink != 0 {
		return nil, errManifest
	}
	p := &LabSourcePlan{root: root, rootInfo: r}
	var total uint64
	for _, e := range selected {
		if ctx.Err() != nil {
			return nil, errManifest
		}
		info, err := labSourceInfo(root, e)
		if err != nil {
			return nil, err
		}
		var size uint64
		if !e.Directory {
			if info.Size() < 0 {
				return nil, errManifest
			}
			size = uint64(info.Size())
		}
		if size > budget.FileBytes || size > budget.TotalBytes-total || size > (64<<20)-total {
			return nil, errManifest
		}
		total += size
		p.entries = append(p.entries, PlannedEntry{Entry: e, Bytes: size})
		p.info = append(p.info, info)
	}
	if err := p.Recheck(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

func labSourceInfo(root string, e Entry) (os.FileInfo, error) {
	parts := strings.Split(e.Path, "/")
	path := root
	for i, part := range parts {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, errManifest
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return nil, errManifest
			}
			continue
		}
		if (e.Directory && !info.IsDir()) || (!e.Directory && !info.Mode().IsRegular()) {
			return nil, errManifest
		}
		return captureLabSourceInfo(path, e.Directory)
	}
	return nil, errManifest
}

// Entries returns an independent copy in the caller's selected order.
func (p *LabSourcePlan) Entries() []PlannedEntry {
	if p == nil {
		return nil
	}
	return append([]PlannedEntry(nil), p.entries...)
}

// Recheck detects observed identity, size, mode and modification-time changes.
// It does not detect every concurrent mutation or guarantee immutable bytes.
func (p *LabSourcePlan) Recheck(ctx context.Context) error {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return errManifest
	}
	root, err := captureLabSourceInfo(p.root, true)
	if err != nil || !root.IsDir() || !os.SameFile(root, p.rootInfo) {
		return errManifest
	}
	for i, e := range p.entries {
		if ctx.Err() != nil {
			return errManifest
		}
		info, err := labSourceInfo(p.root, e.Entry)
		old := p.info[i]
		if err != nil || !os.SameFile(old, info) || old.Size() != info.Size() || old.Mode() != info.Mode() || !old.ModTime().Equal(info.ModTime()) {
			return errManifest
		}
	}
	if ctx.Err() != nil {
		return errManifest
	}
	return nil
}
