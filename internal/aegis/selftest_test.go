package aegis

import "testing"

func TestSyntheticKnownAnswer(t *testing.T) {
	if err := SelfTest(); err != nil {
		t.Fatal(err)
	}
}
