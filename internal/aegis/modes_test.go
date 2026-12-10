package aegis

import (
	"fmt"
	"testing"
)

func TestLabCredentialPolicy(t *testing.T) {
	p := PasswordProfile{65536, 3, 4, 16, 32}
	budget := PasswordBudget{65536, 4}
	for _, mode := range []string{"PERSONAL", "QUANTUM", "FORTRESS", "", "unknown", "fortress"} {
		for _, password := range []bool{false, true} {
			for _, hybrid := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/password=%t/hybrid=%t", mode, password, hybrid), func(t *testing.T) {
					policy := LabCredentialPolicy{Mode: mode, HybridRecipient: hybrid}
					if password {
						policy.Password = &p
					}
					want := (mode == "PERSONAL" && password && !hybrid) || (mode == "QUANTUM" && !password && hybrid) || (mode == "FORTRESS" && password && hybrid)
					if (AdmitLabCredentialPolicy(policy, budget) == nil) != want {
						t.Fatal("incorrect declaration admission")
					}
				})
			}
		}
	}
	for _, mode := range []string{"PERSONAL", "FORTRESS"} {
		policy := LabCredentialPolicy{Mode: mode, Password: &p, HybridRecipient: mode == "FORTRESS"}
		if AdmitLabCredentialPolicy(policy, PasswordBudget{}) == nil {
			t.Fatal("accepted insufficient resources")
		}
		bad := p
		bad.Passes = 1
		policy.Password = &bad
		if AdmitLabCredentialPolicy(policy, budget) == nil {
			t.Fatal("accepted unsupported password profile")
		}
	}
}
