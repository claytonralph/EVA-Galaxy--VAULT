//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// A full credential holder can construct valid AEAD content but cannot thereby
// impersonate the pinned sender. This test uses disposable public fixtures only.
// A valid archive under a different explicit trust pin is the positive control.
// Replay of the original is deliberately accepted: no trusted freshness state
// is provided by this laboratory API. These are tests, not reduction proofs.
func TestSenderTrustBoundary(t *testing.T) {
	ctx := context.Background()
	for i, f := range modeFixtures(t) {
		t.Run([]string{"personal", "quantum", "fortress"}[i], func(t *testing.T) {
			original := &memSource{files: map[string][]byte{"fixture.txt": []byte("public alpha")}}
			changed := &memSource{files: map[string][]byte{"fixture.txt": []byte("public bravo")}}
			archive, plan, _ := build(t, f, original, Options{})
			ins, err := Inspect(ctx, bytes.NewReader(archive), uint64(len(archive)), signer(t).Public())
			if err != nil {
				t.Fatal(err)
			}
			keys, err := OpenKeys(limiter(t), ins, f.open, policy(f.mode))
			if err != nil {
				t.Fatal(err)
			}
			defer keys.Clear()
			other, err := NewSigner(bytes.Repeat([]byte{0x79}, 32))
			if err != nil {
				t.Fatal(err)
			}
			replacement, err := PlanArchive(ctx, changed, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if replacement.N != plan.N || replacement.Cat.M != plan.Cat.M {
				t.Fatal("fixture shape mismatch")
			}
			plaintext, m := stream(t, replacement.Cat, block(CodecRaw, uint32(len(changed.files["fixture.txt"])), changed.files["fixture.txt"]), plan.N)
			// Deliberate synthetic key/nonce reuse solely to test recipient authority.
			fg := &forger{core: ins.Core, h: ins.Header, hh: ins.HH, keys: keys, sk: other}
			candidate := fg.seal(t, plaintext, m)
			t.Run("original-pin-refuses-other-sender", func(t *testing.T) {
				if _, err := Inspect(ctx, bytes.NewReader(candidate), uint64(len(candidate)), signer(t).Public()); !errors.Is(err, ErrPublic) {
					t.Fatalf("wrong trust result: %v", err)
				}
			})
			t.Run("substituted-original-trailer-refused", func(t *testing.T) {
				bad := bytes.Clone(candidate)
				copy(bad[len(bad)-TrailerBytes:], archive[len(archive)-TrailerBytes:])
				if _, err := Inspect(ctx, bytes.NewReader(bad), uint64(len(bad)), signer(t).Public()); !errors.Is(err, ErrPublic) {
					t.Fatalf("wrong signature result: %v", err)
				}
			})
			t.Run("different-explicit-pin-positive-control", func(t *testing.T) {
				otherIns, err := Inspect(ctx, bytes.NewReader(candidate), uint64(len(candidate)), other.Public())
				if err != nil {
					t.Fatal(err)
				}
				stage := newMemStage()
				if _, err := Extract(ctx, bytes.NewReader(candidate), otherIns, keys, nil, admitTo(stage)); err != nil {
					t.Fatal(err)
				}
				sameContent(t, changed, stage)
			})
			t.Run("second-pass-substitution-aborts", func(t *testing.T) {
				stage := newMemStage()
				if _, err := Extract(ctx, bytes.NewReader(candidate), ins, keys, nil, admitTo(stage)); !errors.Is(err, ErrContent) {
					t.Fatalf("substitution result: %v", err)
				}
				if !stage.aborted || len(stage.files) != 0 {
					t.Fatal("unconfirmed stage not aborted")
				}
			})
			t.Run("original-replay-is-not-freshness", func(t *testing.T) {
				stage := newMemStage()
				if _, err := extractBytes(t, ctx, archive, f.open, f.mode, nil, stage); err != nil {
					t.Fatal(err)
				}
				sameContent(t, original, stage)
			})
		})
	}
}
