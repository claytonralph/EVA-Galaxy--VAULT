package nexus

import (
	"context"
	"reflect"
	"testing"
)

func TestPlanLabRestore(t *testing.T) {
	ctx := context.Background()
	input := []PlannedEntry{{Entry{"a/b", false}, 4}, {Entry{"a", true}, 0}, {Entry{"empty", false}, 0}}
	budget := RestoreBudget{3, 4, 4}
	want := []PlannedEntry{input[1], input[2], input[0]}
	got, err := PlanLabRestore(ctx, input, budget)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("plan", err)
	}
	got[0].Path = "changed"
	if input[1].Path != "a" {
		t.Fatal("aliased input")
	}
	for _, tc := range []struct {
		name    string
		entries []PlannedEntry
		budget  RestoreBudget
	}{
		{"entry cap", input, RestoreBudget{2, 4, 4}},
		{"total cap", input, RestoreBudget{3, 3, 4}},
		{"file cap", input, RestoreBudget{3, 4, 3}},
		{"directory data", []PlannedEntry{{Entry{"a", true}, 1}}, budget},
		{"missing parent", input[:1], budget},
		{"path collision", []PlannedEntry{{Entry{"a", false}, 0}, {Entry{"A", false}, 0}}, budget},
		{"traversal", []PlannedEntry{{Entry{"../a", false}, 0}}, budget},
		{"overflow", []PlannedEntry{{Entry{"a", false}, ^uint64(0)}, {Entry{"b", false}, 1}}, RestoreBudget{2, ^uint64(0), ^uint64(0)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if v, e := PlanLabRestore(ctx, tc.entries, tc.budget); v != nil || e == nil {
				t.Fatal("invalid plan accepted")
			}
		})
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if v, e := PlanLabRestore(c, input, budget); v != nil || e == nil {
		t.Fatal("cancelled")
	}
	if v, e := PlanLabRestore(nil, input, budget); v != nil || e == nil {
		t.Fatal("nil context")
	}
	if v, e := PlanLabRestore(ctx, nil, RestoreBudget{}); e != nil || len(v) != 0 {
		t.Fatal("empty plan")
	}
}
