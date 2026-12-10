// Package labidentity exposes only deliberately public synthetic key identities.
// It is not a credential store, trust authority, or production key generator.
package labidentity

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

type Identity struct {
	ID          string `json:"id"`
	Role        string `json:"role"`
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint"`
}
type Catalogue struct {
	Schema          int        `json:"schema"`
	SyntheticOnly   bool       `json:"synthetic_only"`
	ProductionReady bool       `json:"production_ready"`
	Identities      []Identity `json:"identities"`
}

// PublicCatalogue derives four fixed test keys from PUBLIC, domain-separated
// seeds. Never use these keys for real archives. Only the public fingerprints
// are returned; no secret bytes, credentials, or files are exported.
func PublicCatalogue() (Catalogue, error) {
	c := Catalogue{Schema: 1, SyntheticOnly: true, ProductionReady: false}
	for _, role := range []string{"recipient", "sender"} {
		for _, name := range []string{"alpha", "beta"} {
			id := role + "-" + name
			seed := sha256.Sum256([]byte("VTM LABS PUBLIC TEST IDENTITY / X.VI / " + id))
			var pub []byte
			var algorithm string
			switch role {
			case "recipient":
				k, err := hpke.MLKEM768X25519().NewPrivateKey(seed[:])
				if err != nil {
					return Catalogue{}, fmt.Errorf("synthetic recipient: %w", err)
				}
				pub = k.PublicKey().Bytes()
				algorithm = "ML-KEM-768+X25519"
			case "sender":
				k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
				if err != nil {
					return Catalogue{}, fmt.Errorf("synthetic sender: %w", err)
				}
				pub = k.PublicKey().Bytes()
				algorithm = "ML-DSA-65"
			}
			digest := sha256.Sum256(pub)
			c.Identities = append(c.Identities, Identity{id, role, algorithm, hex.EncodeToString(digest[:])})
		}
	}
	return c, nil
}
