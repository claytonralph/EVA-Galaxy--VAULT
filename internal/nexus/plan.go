package nexus

import (
	"context"
	"sort"
	"strings"
)

// PlannedEntry carries declared restored size. It is not a trusted observation.
type PlannedEntry struct {
	Entry
	Bytes uint64
}

// RestoreBudget applies to an empty staging directory. This planner does not
// inspect a filesystem, allocate storage, or authorise file operations.
type RestoreBudget struct {
	Entries    uint32
	TotalBytes uint64
	FileBytes  uint64
}

// PlanLabRestore checks metadata and declared size bounds, then returns an
// independent, parent-before-child plan. No writes or extraction take place.
// A real extractor must independently enforce size, identity and no-replace.
func PlanLabRestore(ctx context.Context, input []PlannedEntry, budget RestoreBudget) ([]PlannedEntry, error) {
	if ctx == nil || ctx.Err() != nil || len(input) > MaxEntries || uint64(len(input)) > uint64(budget.Entries) {
		return nil, errManifest
	}
	entries := make([]Entry, 0, len(input))
	var total uint64
	for _, e := range input {
		if ctx.Err() != nil || (e.Directory && e.Bytes != 0) || e.Bytes > budget.FileBytes || e.Bytes > budget.TotalBytes-total {
			return nil, errManifest
		}
		total += e.Bytes
		entries = append(entries, e.Entry)
	}
	if ValidateManifest(entries) != nil {
		return nil, errManifest
	}
	out := append([]PlannedEntry{}, input...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Path, out[j].Path
		ad, bd := strings.Count(a, "/"), strings.Count(b, "/")
		if ad != bd {
			return ad < bd
		}
		return a < b
	})
	if ctx.Err() != nil {
		return nil, errManifest
	}
	return out, nil
}
