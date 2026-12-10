package nexus

import (
	"bytes"
	"context"
	"reflect"
	"testing"
)

func TestLabManifestEncoder(t *testing.T) {
	ctx := context.Background()
	entries := stageFixture()
	budget := RestoreBudget{5, 7, 4}
	expected := contentFixture(entries)
	for _, tc := range []struct {
		name    string
		entries []ContentEntry
		budget  RestoreBudget
		limit   int
		ok      bool
	}{
		{"exact-bound", entries, budget, len(expected), true},
		{"extra-capacity", entries, budget, len(expected) + 1, true},
		{"short-bound", entries, budget, len(expected) - 1, false},
		{"invalid-bound", entries, budget, -1, false},
		{"over-hard-bound", entries, budget, MaxLabContentMetadata + 1, false},
		{"entry-budget", entries, RestoreBudget{4, 7, 4}, len(expected), false},
		{"total-budget", entries, RestoreBudget{5, 6, 4}, len(expected), false},
		{"duplicate", append(append([]ContentEntry{}, entries...), entries[0]), RestoreBudget{6, 10, 4}, MaxLabContentMetadata, false},
		{"empty", []ContentEntry{}, RestoreBudget{}, 8, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := EncodeLabContentManifest(ctx, tc.entries, tc.budget, tc.limit)
			if (err == nil) != tc.ok || (!tc.ok && out != nil) {
				t.Fatal(err)
			}
			if tc.ok {
				if !bytes.Equal(out, contentFixture(tc.entries)) {
					t.Fatal("fixture correspondence")
				}
				got, err := DecodeLabContentManifest(ctx, bytes.NewReader(out), tc.budget)
				if err != nil || !reflect.DeepEqual(got, tc.entries) {
					t.Fatal(got, err)
				}
			}
		})
	}
	t.Run("cancelled", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		cancel()
		if out, err := EncodeLabContentManifest(c, entries, budget, len(expected)); err == nil || out != nil {
			t.Fatal(err)
		}
	})
}
