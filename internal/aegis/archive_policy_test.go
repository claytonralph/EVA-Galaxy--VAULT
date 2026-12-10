package aegis

import "testing"

func TestAdmitLabArchivePolicy(t *testing.T) {
	p := PasswordProfile{65536, 3, 4, 16, 32}
	personal := LabCredentialPolicy{Mode: "PERSONAL", Password: &p}
	quantum := LabCredentialPolicy{Mode: "QUANTUM", HybridRecipient: true}
	fortress := LabCredentialPolicy{Mode: "FORTRESS", Password: &p, HybridRecipient: true}
	budget := ArchivePolicyBudget{PasswordBudget{65536, 4}, 16, 393216}
	many := make([]LabCredentialPolicy, MaxLabSlots+1)
	for i := range many {
		many[i] = quantum
	}
	invalid := p
	invalid.Passes = 1
	for _, tc := range []struct {
		name, mode string
		slots      []LabCredentialPolicy
		budget     ArchivePolicyBudget
		ok         bool
	}{
		{"personal", "PERSONAL", []LabCredentialPolicy{personal}, budget, true},
		{"quantum", "QUANTUM", []LabCredentialPolicy{quantum}, budget, true},
		{"fortress", "FORTRESS", []LabCredentialPolicy{fortress}, budget, true},
		{"two-fortress", "FORTRESS", []LabCredentialPolicy{fortress, fortress}, budget, true},
		{"aggregate-cap", "FORTRESS", []LabCredentialPolicy{fortress, fortress, fortress}, budget, false},
		{"mixed-modes", "FORTRESS", []LabCredentialPolicy{fortress, personal}, budget, false},
		{"mixed-recipient", "FORTRESS", []LabCredentialPolicy{fortress, quantum}, budget, false},
		{"missing-password", "FORTRESS", []LabCredentialPolicy{{Mode: "FORTRESS", HybridRecipient: true}}, budget, false},
		{"missing-recipient", "FORTRESS", []LabCredentialPolicy{{Mode: "FORTRESS", Password: &p}}, budget, false},
		{"unknown-mode", "UNKNOWN", []LabCredentialPolicy{{Mode: "UNKNOWN"}}, budget, false},
		{"empty", "QUANTUM", nil, budget, false},
		{"hard-cap", "QUANTUM", many, ArchivePolicyBudget{SlotLimit: 99}, false},
		{"exact-hard-cap", "QUANTUM", many[:16], budget, true},
		{"caller-cap", "QUANTUM", many[:2], ArchivePolicyBudget{SlotLimit: 1}, false},
		{"no-work-budget", "PERSONAL", []LabCredentialPolicy{personal}, ArchivePolicyBudget{Password: budget.Password, SlotLimit: 1}, false},
		{"invalid-profile", "PERSONAL", []LabCredentialPolicy{{Mode: "PERSONAL", Password: &invalid}}, budget, false},
		{"zero-password-budget-quantum", "QUANTUM", []LabCredentialPolicy{quantum}, ArchivePolicyBudget{SlotLimit: 1}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (AdmitLabArchivePolicy(tc.mode, tc.slots, tc.budget) == nil) != tc.ok {
				t.Fatal("incorrect archive policy admission")
			}
		})
	}
}
