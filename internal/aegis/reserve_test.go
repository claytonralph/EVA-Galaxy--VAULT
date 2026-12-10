package aegis

import (
	"sync"
	"testing"
)

func TestPasswordAdmissionConcurrent(t *testing.T) {
	p := PasswordProfile{65536, 3, 4, 16, 32}
	a := NewPasswordAdmission(PasswordBudget{131072, 8})
	const workers = 32
	var wg sync.WaitGroup
	releases := make(chan func(), workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := a.TryReserve(p)
			if e == nil {
				releases <- r
			} else if r != nil {
				t.Error("rejected lease returned release")
			}
		}()
	}
	wg.Wait()
	close(releases)
	if len(releases) != 2 {
		t.Fatal("expected two reservations", len(releases))
	}
	if r, e := a.TryReserve(p); e == nil || r != nil {
		t.Fatal("overcommitted")
	}
	for release := range releases {
		wg.Add(2)
		go func() { defer wg.Done(); release() }()
		go func() { defer wg.Done(); release() }()
	}
	wg.Wait()
	r, e := a.TryReserve(PasswordProfile{131072, 3, 4, 16, 32})
	if e != nil {
		t.Fatal(e)
	}
	r()
}
func TestPasswordAdmissionPolicies(t *testing.T) {
	p := PasswordProfile{65536, 3, 4, 16, 32}
	for _, b := range []PasswordBudget{{65535, 4}, {131072, 3}, {0, 0}} {
		if r, e := NewPasswordAdmission(b).TryReserve(p); e == nil || r != nil {
			t.Fatal("invalid capacity")
		}
	}
	var a *PasswordAdmission
	if r, e := a.TryReserve(p); e == nil || r != nil {
		t.Fatal("nil admission")
	}
	a = NewPasswordAdmission(PasswordBudget{65536, 4})
	p.Passes = 1
	if r, e := a.TryReserve(p); e == nil || r != nil {
		t.Fatal("invalid profile")
	}
}
