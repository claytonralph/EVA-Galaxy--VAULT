package nexus

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// PlanLabSelection expands only explicitly selected directories. Ancestors
// needed by the manifest are included as metadata, not recursively selected.
// This read-only laboratory operation requires a stable, trusted root and
// ancestors. It is not race-free traversal of a hostile filesystem.
func PlanLabSelection(ctx context.Context, root string, selected []Entry, budget RestoreBudget) (*LabSourcePlan, error) {
	limit := min(uint64(budget.Entries), 4096)
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(root) || len(selected) == 0 || uint64(len(selected)) > limit {
		return nil, errManifest
	}
	root = filepath.Clean(root)
	r, err := captureLabSourceInfo(root, true)
	if err != nil || !r.IsDir() || r.Mode()&os.ModeSymlink != 0 {
		return nil, errManifest
	}
	p := &LabSourcePlan{root: root, rootInfo: r}
	seen := make(map[string]int)
	expanded := make(map[string]bool)
	explicit := make(map[string]bool)
	var total uint64
	var metadata int
	add := func(e Entry) error {
		if ctx.Err() != nil || !validSelectionPath(e.Path) {
			return errManifest
		}
		key := strings.ToLower(e.Path)
		if i, ok := seen[key]; ok {
			if p.entries[i].Entry != e {
				return errManifest
			}
			return nil
		}
		if uint64(len(p.entries)) >= limit || len(e.Path) > maxMetadata-metadata {
			return errManifest
		}
		info, err := labSourceInfo(root, e)
		if err != nil {
			return err
		}
		var size uint64
		if !e.Directory {
			if info.Size() < 0 {
				return errManifest
			}
			size = uint64(info.Size())
		}
		if size > budget.FileBytes || size > budget.TotalBytes-total || size > (64<<20)-total {
			return errManifest
		}
		total += size
		metadata += len(e.Path)
		seen[key] = len(p.entries)
		p.entries = append(p.entries, PlannedEntry{Entry: e, Bytes: size})
		p.info = append(p.info, info)
		return nil
	}
	var walk func(Entry) error
	walk = func(e Entry) error {
		if err := add(e); err != nil {
			return err
		}
		if !e.Directory || expanded[e.Path] {
			return nil
		}
		expanded[e.Path] = true
		path := filepath.Join(root, filepath.FromSlash(e.Path))
		f, err := os.Open(path)
		if err != nil {
			return errManifest
		}
		defer f.Close()
		old := p.info[seen[strings.ToLower(e.Path)]]
		info, err := f.Stat()
		if err != nil || !sameLabSource(old, info) {
			return errManifest
		}
		for {
			if ctx.Err() != nil {
				return errManifest
			}
			children, err := f.ReadDir(1)
			if err == io.EOF && len(children) == 0 {
				break
			}
			if err != nil || len(children) != 1 {
				return errManifest
			}
			child := children[0]
			if !validComponent(child.Name()) || child.Type()&os.ModeSymlink != 0 {
				return errManifest
			}
			if err := walk(Entry{Path: e.Path + "/" + child.Name(), Directory: child.IsDir()}); err != nil {
				return err
			}
		}
		info, err = f.Stat()
		if err != nil || !sameLabSource(old, info) {
			return errManifest
		}
		return nil
	}
	for _, e := range selected {
		if !validSelectionPath(e.Path) || explicit[strings.ToLower(e.Path)] {
			return nil, errManifest
		}
		explicit[strings.ToLower(e.Path)] = true
		parts := strings.Split(e.Path, "/")
		for i := 1; i < len(parts); i++ {
			if err := add(Entry{Path: strings.Join(parts[:i], "/"), Directory: true}); err != nil {
				return nil, err
			}
		}
		if err := walk(e); err != nil {
			return nil, err
		}
	}
	// Sort indices so entry metadata remains paired with its observed identity.
	order := make([]int, len(p.entries))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool { return p.entries[order[i]].Path < p.entries[order[j]].Path })
	out := &LabSourcePlan{root: root, rootInfo: r}
	for _, i := range order {
		out.entries = append(out.entries, p.entries[i])
		out.info = append(out.info, p.info[i])
	}
	if _, err := PlanLabRestore(ctx, out.entries, budget); err != nil {
		return nil, err
	}
	if err := out.Recheck(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

func validSelectionPath(path string) bool {
	if len(path) == 0 || len(path) > maxPath {
		return false
	}
	parts := strings.Split(path, "/")
	if len(parts) > maxDepth {
		return false
	}
	for _, part := range parts {
		if !validComponent(part) {
			return false
		}
	}
	return true
}

func sameLabSource(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
