package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

func TestBrowsePublicFixtureCapsule(t *testing.T) {
	ctx := context.Background()
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	pin := sha256.Sum256(pk)
	wrong := sha256.Sum256([]byte("wrong"))
	dk, mk := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	data := []byte("public example")
	entries := []nexus.ContentEntry{{PlannedEntry: nexus.PlannedEntry{Entry: nexus.Entry{Path: "dir", Directory: true}}}, {PlannedEntry: nexus.PlannedEntry{Entry: nexus.Entry{Path: "dir/example.txt"}, Bytes: uint64(len(data))}, Digest: sha256.Sum256(data)}}
	budget := nexus.RestoreBudget{Entries: 2, TotalBytes: 100, FileBytes: 100}
	wire, err := BuildLabCapsule(ctx, bytes.NewReader(data), entries, budget, dk, mk, pk, func(m []byte) ([]byte, error) { return sk.SignDeterministic(m, &mldsa.Options{Context: labContext}) })
	if err != nil {
		t.Fatal(err)
	}
	t.Run("complete", func(t *testing.T) {
		plan, e := BrowsePublicFixtureCapsule(ctx, bytes.NewReader(wire), dk, mk, &pin, budget)
		if e != nil || len(plan) != 2 || plan[0] != entries[0].PlannedEntry || plan[1] != entries[1].PlannedEntry {
			t.Fatal(plan, e)
		}
	})
	mutate := func(i int) []byte { b := bytes.Clone(wire); b[i] ^= 1; return b }
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for _, tc := range []struct {
		name         string
		ctx          context.Context
		wire, dk, mk []byte
		pin          *[32]byte
		budget       nexus.RestoreBudget
	}{
		{"wrong-data-key", ctx, wire, mk, mk, &pin, budget},
		{"wrong-distinct-data-key", ctx, wire, bytes.Repeat([]byte{3}, 32), mk, &pin, budget},
		{"wrong-metadata-key", ctx, wire, dk, bytes.Repeat([]byte{3}, 32), &pin, budget},
		{"wrong-pin", ctx, wire, dk, mk, &wrong, budget},
		{"missing-pin", ctx, wire, dk, mk, nil, budget},
		{"corrupt-metadata", ctx, mutate(capsulePrefixBytes), dk, mk, &pin, budget},
		{"corrupt-content", ctx, mutate(len(wire) - 1), dk, mk, &pin, budget},
		{"truncated", ctx, wire[:len(wire)-1], dk, mk, &pin, budget},
		{"trailing", ctx, append(bytes.Clone(wire), 0), dk, mk, &pin, budget},
		{"entry-budget", ctx, wire, dk, mk, &pin, nexus.RestoreBudget{Entries: 1, TotalBytes: 100, FileBytes: 100}},
		{"byte-budget", ctx, wire, dk, mk, &pin, nexus.RestoreBudget{Entries: 2, TotalBytes: 1, FileBytes: 1}},
		{"cancelled", cancelled, wire, dk, mk, &pin, budget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, e := BrowsePublicFixtureCapsule(tc.ctx, bytes.NewReader(tc.wire), tc.dk, tc.mk, tc.pin, tc.budget)
			if e == nil || p != nil {
				t.Fatal("partial or invalid listing", p, e)
			}
		})
	}
}
