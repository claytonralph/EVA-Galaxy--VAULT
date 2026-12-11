//go:build go1.27 && nx2portable && finalis_lab

package main

import (
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/labidentity"
	"testing"
)

func TestMaintenanceFixtureDenylistMatchesCatalogue(t *testing.T) {
	cat, err := labidentity.PublicCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Identities) != len(publicFixturePins) {
		t.Fatal("fixture count mismatch")
	}
	for _, id := range cat.Identities {
		found := false
		for _, pin := range publicFixturePins {
			if pin == id.Fingerprint {
				found = true
			}
		}
		if !found {
			t.Fatal("missing fixture fingerprint", id.ID)
		}
	}
}
