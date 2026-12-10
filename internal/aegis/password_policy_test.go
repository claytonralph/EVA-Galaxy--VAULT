package aegis

import "testing"

func TestPasswordProfileAdmission(t *testing.T) {
	base := PasswordProfile{65536, 3, 4, 16, 32}
	budget := PasswordBudget{262144, 4}
	for _, tc := range []struct {
		name string
		p    PasswordProfile
		b    PasswordBudget
		ok   bool
	}{
		{"64MiB", base, budget, true},
		{"128MiB", PasswordProfile{131072, 3, 4, 16, 32}, budget, true},
		{"256MiB", PasswordProfile{262144, 3, 4, 16, 32}, budget, true},
		{"unsupported intermediate", PasswordProfile{98304, 3, 4, 16, 32}, budget, false},
		{"zero memory", PasswordProfile{0, 3, 4, 16, 32}, budget, false},
		{"max memory field", PasswordProfile{^uint32(0), 3, 4, 16, 32}, budget, false},
		{"weak passes", PasswordProfile{65536, 1, 4, 16, 32}, budget, false},
		{"excess passes", PasswordProfile{65536, ^uint32(0), 4, 16, 32}, budget, false},
		{"lanes", PasswordProfile{65536, 3, 255, 16, 32}, budget, false},
		{"salt", PasswordProfile{65536, 3, 4, 8, 32}, budget, false},
		{"output", PasswordProfile{65536, 3, 4, 16, 16}, budget, false},
		{"exact budget", base, PasswordBudget{65536, 4}, true},
		{"memory short", base, PasswordBudget{65535, 4}, false},
		{"lanes short", base, PasswordBudget{262144, 3}, false},
		{"zero budget", base, PasswordBudget{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (AdmitPasswordProfile(tc.p, tc.b) == nil) != tc.ok {
				t.Fatal("wrong admission decision")
			}
		})
	}
}
