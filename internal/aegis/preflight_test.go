package aegis

import (
	"context"
	"errors"
	"testing"
)

func TestReadLabPolicy(t *testing.T) {
	ctx := context.Background()
	p := PasswordProfile{65536, 3, 4, 16, 32}
	valid := LabCredentialPolicy{Mode: "FORTRESS", Password: &p, HybridRecipient: true}
	b := ArchivePolicyBudget{PasswordBudget{65536, 4}, 16, 393216}
	for _, tc := range []struct {
		name, mode string
		count      uint32
		calls      int
	}{
		{"zero", "FORTRESS", 0, 0},
		{"over-limit", "FORTRESS", 17, 0},
		{"unknown", "UNKNOWN", 1, 0},
		{"work-cap", "FORTRESS", 4, 3},
		{"mode-mismatch", "PERSONAL", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			out, err := ReadLabPolicy(ctx, tc.mode, tc.count, b, func() (LabCredentialPolicy, error) {
				calls++
				return valid, nil
			})
			if out != nil || err != errPasswordPolicy || calls != tc.calls {
				t.Fatal("preflight decision", calls, err)
			}
		})
	}
	t.Run("detached-snapshot", func(t *testing.T) {
		out, err := ReadLabPolicy(ctx, "FORTRESS", 2, b, func() (LabCredentialPolicy, error) { return valid, nil })
		if err != nil || len(out) != 2 || out[0].Password == &p || out[0].Password == out[1].Password {
			t.Fatal("snapshot", err)
		}
		out[0].Password.Passes = 1
		if p.Passes != 3 || out[1].Password.Passes != 3 {
			t.Fatal("shared profile")
		}
	})
	t.Run("read-error", func(t *testing.T) {
		out, err := ReadLabPolicy(ctx, "FORTRESS", 1, b, func() (LabCredentialPolicy, error) { return valid, errors.New("fixture error") })
		if out != nil || err != errPasswordPolicy {
			t.Fatal("reader failure")
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		defer cancel()
		out, err := ReadLabPolicy(c, "FORTRESS", 1, b, func() (LabCredentialPolicy, error) { cancel(); return valid, nil })
		if out != nil || err != errPasswordPolicy {
			t.Fatal("cancellation")
		}
	})
	t.Run("caller-cap", func(t *testing.T) {
		small := b
		small.SlotLimit = 1
		out, err := ReadLabPolicy(ctx, "FORTRESS", 2, small, func() (LabCredentialPolicy, error) { t.Fatal("unexpected read"); return valid, nil })
		if out != nil || err != errPasswordPolicy {
			t.Fatal("caller limit")
		}
	})
}
