package nexus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

type labReadFunc func([]byte) (int, error)

func (f labReadFunc) Read(p []byte) (int, error) { return f(p) }

func TestVerifyLabRestoreContent(t *testing.T) {
	ctx := context.Background()
	entries := []ContentEntry{
		{PlannedEntry{Entry{"dir/z", false}, 3}, sha256.Sum256([]byte("abc"))},
		{PlannedEntry{Entry{"dir", true}, 0}, [32]byte{}},
		{PlannedEntry{Entry{"empty", false}, 0}, sha256.Sum256(nil)},
		{PlannedEntry{Entry{"a", false}, 2}, sha256.Sum256([]byte("de"))},
	}
	budget := RestoreBudget{4, 5, 3}
	want := []PlannedEntry{entries[3].PlannedEntry, entries[1].PlannedEntry, entries[2].PlannedEntry, entries[0].PlannedEntry}
	for _, tc := range []struct {
		name string
		r    io.Reader
	}{
		{"single-read", strings.NewReader("abcde")},
		{"segmented", io.MultiReader(strings.NewReader("a"), strings.NewReader("bcd"), strings.NewReader("e"))},
		{"data-and-EOF", labReadFunc(func(p []byte) (int, error) { return copy(p, "abcde"), io.EOF })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := VerifyLabRestoreContent(ctx, tc.r, entries, budget)
			if err != nil || !reflect.DeepEqual(plan, want) {
				t.Fatal("plan", err)
			}
			plan[0].Path = "changed"
			if entries[3].Path != "a" {
				t.Fatal("plan aliases input")
			}
		})
	}
	for _, tc := range []struct {
		name string
		r    io.Reader
	}{
		{"incomplete", strings.NewReader("abcd")},
		{"additional-byte", strings.NewReader("abcdef")},
		{"content-mismatch", strings.NewReader("abXde")},
		{"reader-error", labReadFunc(func([]byte) (int, error) { return 0, errors.New("read failed") })},
		{"no-progress", labReadFunc(func([]byte) (int, error) { return 0, nil })},
		{"nil-source", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if plan, err := VerifyLabRestoreContent(ctx, tc.r, entries, budget); plan != nil || err == nil {
				t.Fatal("plan released on failure")
			}
		})
	}
	t.Run("budget-before-read", func(t *testing.T) {
		r := labReadFunc(func([]byte) (int, error) { t.Fatal("unexpected read"); return 0, io.EOF })
		if p, e := VerifyLabRestoreContent(ctx, r, entries, RestoreBudget{4, 4, 3}); p != nil || e == nil {
			t.Fatal("budget")
		}
	})
	t.Run("cancel-during-read", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		r := labReadFunc(func(p []byte) (int, error) { n := copy(p, "abcde"); cancel(); return n, io.EOF })
		if p, e := VerifyLabRestoreContent(c, r, entries, budget); p != nil || e == nil {
			t.Fatal("cancelled")
		}
	})
	t.Run("read-bound", func(t *testing.T) {
		read := 0
		r := labReadFunc(func(p []byte) (int, error) { read += len(p); return len(p), nil })
		if p, e := VerifyLabRestoreContent(ctx, r, entries, budget); p != nil || e == nil || read != 6 {
			t.Fatal("read limit", read)
		}
	})
	t.Run("empty", func(t *testing.T) {
		if p, e := VerifyLabRestoreContent(ctx, bytes.NewReader(nil), nil, RestoreBudget{}); e != nil || len(p) != 0 {
			t.Fatal("empty", e)
		}
	})
	t.Run("multi-buffer", func(t *testing.T) {
		data := bytes.Repeat([]byte("public fixture"), 10000)
		n := uint64(len(data))
		x := []ContentEntry{{PlannedEntry{Entry{"fixture", false}, n}, sha256.Sum256(data)}}
		if p, e := VerifyLabRestoreContent(ctx, bytes.NewReader(data), x, RestoreBudget{1, n, n}); e != nil || len(p) != 1 {
			t.Fatal("large fixture", e)
		}
	})
}
