package space

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestCapacityPolicy(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "fixture")
	if err := os.WriteFile(file, []byte("public fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		demand     Demand
		available  uint64
		want       error
		calls      int
		path       string
		cancel     bool
		observeErr bool
	}{
		{"exact", Demand{10, 2, 3}, 15, nil, 1, root, false, false},
		{"surplus", Demand{10, 2, 3}, 16, nil, 1, root, false, false},
		{"short", Demand{10, 2, 3}, 14, ErrCapacity, 1, root, false, false},
		{"empty-volume", Demand{10, 2, 3}, 0, ErrCapacity, 1, root, false, false},
		{"zero-demand", Demand{}, 15, ErrDemand, 0, root, false, false},
		{"overhead-overflow", Demand{math.MaxUint64, 1, 0}, 15, ErrDemand, 0, root, false, false},
		{"margin-overflow", Demand{math.MaxUint64 - 1, 1, 1}, 15, ErrDemand, 0, root, false, false},
		{"max-valid", Demand{math.MaxUint64 - 2, 1, 1}, math.MaxUint64, nil, 1, root, false, false},
		{"relative", Demand{1, 0, 0}, 15, ErrObservation, 0, "relative", false, false},
		{"regular-file", Demand{1, 0, 0}, 15, ErrObservation, 0, file, false, false},
		{"missing", Demand{1, 0, 0}, 15, ErrObservation, 0, filepath.Join(root, "missing"), false, false},
		{"cancelled", Demand{1, 0, 0}, 15, ErrObservation, 0, root, true, false},
		{"observation-error", Demand{1, 0, 0}, 15, ErrObservation, 1, root, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			calls := 0
			r, err := check(ctx, tc.path, tc.demand, func(string) (uint64, error) {
				calls++
				if tc.observeErr {
					return 0, errors.New("fixture")
				}
				return tc.available, nil
			})
			if !errors.Is(err, tc.want) || calls != tc.calls {
				t.Fatal(r, err, calls)
			}
			if err == nil || errors.Is(err, ErrCapacity) {
				n, _ := tc.demand.required()
				if r != (Report{tc.available, n}) {
					t.Fatal(r)
				}
			} else if r != (Report{}) {
				t.Fatal(r)
			}
		})
	}
	t.Run("cancel-during-observation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r, err := check(ctx, root, Demand{1, 0, 0}, func(string) (uint64, error) { cancel(); return 100, nil })
		if !errors.Is(err, ErrObservation) || r != (Report{}) {
			t.Fatal(r, err)
		}
	})
	t.Run("nil-context", func(t *testing.T) {
		r, err := Check(nil, root, Demand{1, 0, 0})
		if !errors.Is(err, ErrObservation) || r != (Report{}) {
			t.Fatal(r, err)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		link := filepath.Join(root, "link")
		if err := os.Symlink(root, link); err != nil {
			t.Skip(err)
		}
		r, err := Check(context.Background(), link, Demand{1, 0, 0})
		if !errors.Is(err, ErrObservation) || r != (Report{}) {
			t.Fatal(r, err)
		}
	})
	if b, err := os.ReadFile(file); err != nil || string(b) != "public fixture" {
		t.Fatal(b, err)
	}
}

func TestBlocksToBytes(t *testing.T) {
	for _, tc := range []struct {
		name               string
		blocks, size, want uint64
		err                bool
	}{
		{"normal", 10, 4096, 40960, false}, {"empty", 0, 4096, 0, false}, {"zero-unit", 1, 0, 0, true}, {"overflow", math.MaxUint64, 2, 0, true}, {"max", math.MaxUint64, 1, math.MaxUint64, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := blocksToBytes(tc.blocks, tc.size)
			if got != tc.want || (err != nil) != tc.err {
				t.Fatal(got, err)
			}
		})
	}
}

func TestNativeObservation(t *testing.T) {
	root := t.TempDir()
	// The filesystem may legitimately have no available bytes. Either a real
	// successful observation or an insufficient-capacity report is acceptable.
	r, err := Check(context.Background(), root, Demand{StagingBytes: 1})
	if err != nil && !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if r.RequiredBytes != 1 || (err == nil && r.AvailableBytes < 1) {
		t.Fatal(r, err)
	}
	t.Logf("available bytes: %d", r.AvailableBytes)
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}
