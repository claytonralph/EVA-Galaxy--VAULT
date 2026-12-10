//go:build go1.27

package keyschedule

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

func fixture() ([]byte, []byte, [32]byte) {
	k, s := make([]byte, 32), make([]byte, 32)
	for i := range k {
		k[i], s[i] = byte(i), byte(i+32)
	}
	return k, s, sha256.Sum256([]byte("AEGIS laboratory fixture"))
}

func TestLabScheduleVectors(t *testing.T) {
	k, s, c := fixture()
	seen := map[string]bool{}
	for _, tc := range []struct {
		role  Role
		index uint32
		want  string
	}{
		{Commitment, 0, "6a845c0df6ed088e65308b9a21c019fff4de5fd07799d2bb5c06429a9b6d3a44"},
		{Metadata, 0, "b4ec3f21cdc0c84c3d46b2f1484bdfe01c18e6e4707ec839c12bf9cbf1618d86"},
		{Manifest, 0, "908b6f16358054153cca67ffdfa63df46b98a7828246c7b75b9b8e3b0a1c8861"},
		{Chunk, 0, "ecddde21151d2844cb6175b204ee65a7e98786b5c1555d377cc93260bae48eaa"},
		{Chunk, 1, "748705d3b83d50f54c206c27014b934ff6be7be52157b9174852b6f55bc66332"},
		{Chunk, 65535, "d76d19b4b32cf5271c3e64eff83dbb84da367686325d584e2467dec61826c81a"},
	} {
		t.Run(fmt.Sprintf("%d-%d", tc.role, tc.index), func(t *testing.T) {
			got, err := DeriveLabKey(k, s, c, tc.role, tc.index)
			h := hex.EncodeToString(got)
			if err != nil || h != tc.want || seen[h] {
				t.Fatal("vector mismatch", err)
			}
			seen[h] = true
		})
	}
}

func TestLabScheduleAdmission(t *testing.T) {
	k, s, c := fixture()
	for _, tc := range []struct {
		name  string
		key   []byte
		salt  []byte
		role  Role
		index uint32
	}{
		{"short-key", k[:31], s, Metadata, 0},
		{"short-salt", k, s[:31], Metadata, 0},
		{"unknown-role", k, s, 0, 0},
		{"unknown-role-high", k, s, 255, 0},
		{"metadata-index", k, s, Metadata, 1},
		{"manifest-index", k, s, Manifest, 1},
		{"commitment-index", k, s, Commitment, 1},
		{"chunk-limit", k, s, Chunk, MaxLabChunkIndex + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DeriveLabKey(tc.key, tc.salt, c, tc.role, tc.index)
			if got != nil || err != errSchedule {
				t.Fatal("invalid input admitted")
			}
		})
	}
	t.Run("context-separation", func(t *testing.T) {
		a, err := DeriveLabKey(k, s, c, Metadata, 0)
		if err != nil {
			t.Fatal(err)
		}
		c[0] ^= 1
		b, err := DeriveLabKey(k, s, c, Metadata, 0)
		if err != nil || bytes.Equal(a, b) {
			t.Fatal("context separation", err)
		}
	})
	t.Run("salt-separation", func(t *testing.T) {
		a, err := DeriveLabKey(k, s, c, Metadata, 0)
		if err != nil {
			t.Fatal(err)
		}
		newSalt := bytes.Clone(s)
		newSalt[0] ^= 1
		b, err := DeriveLabKey(k, newSalt, c, Metadata, 0)
		if err != nil || bytes.Equal(a, b) {
			t.Fatal("salt separation", err)
		}
	})
}
