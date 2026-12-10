//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// Three complete FORTRESS slots, deliberately permuted, plus an unrelated
// fourth factor pair. Public deterministic fixture secrets ONLY.
func TestNX2RecoveryFactorMatrix(t *testing.T) {
	ctx := context.Background()
	const slots = 3
	passwords := []string{"public everyday A", "public recovery B", "public recovery C", "public unrelated D"}
	priv := make([]hpke.PrivateKey, len(passwords))
	seeds := make([]string, len(passwords))
	prepared := make([][]byte, len(passwords))
	for i, p := range passwords {
		seed := sha256.Sum256([]byte(fmt.Sprintf("VTM PUBLIC NX2 RECOVERY MATRIX / %d", i)))
		k, e := hpke.MLKEM768X25519().NewPrivateKey(seed[:])
		if e != nil {
			t.Fatal(e)
		}
		priv[i] = k
		seeds[i] = hex.EncodeToString(seed[:])
		prepared[i] = pw(t, p)
	}
	defer func() {
		for _, p := range prepared {
			clear(p)
		}
	}()
	factors := make([]credential.Factors, 0, slots)
	for _, i := range []int{2, 0, 1} {
		factors = append(factors, credential.Factors{Password: prepared[i], Recipient: priv[i].PublicKey()})
	}
	sp := SealParams{Limiter: limiter(t), Mode: credential.Fortress, Policy: policy(credential.Fortress), Argon: a64, Revision: 1, Factors: factors}
	src := smallSource()
	plan, e := PlanArchive(ctx, src, Options{Pad: true})
	if e != nil {
		t.Fatal(e)
	}
	var out bytes.Buffer
	sig := signer(t)
	res, e := Write(ctx, &out, plan, sp, sig)
	if e != nil {
		t.Fatal(e)
	}
	if len(res.Header.Slots) != slots {
		t.Fatal("wrong slot count")
	}
	for _, s := range res.Header.Slots {
		if s.Type != credential.Fortress {
			t.Fatal("non-FORTRESS slot")
		}
	}
	ins, e := Inspect(ctx, bytes.NewReader(out.Bytes()), uint64(out.Len()), sig.Public())
	if e != nil {
		t.Fatal(e)
	}
	type testCase struct {
		Password int    `json:"password_index"`
		Key      int    `json:"key_index"`
		Expect   string `json:"expect"`
	}
	var cases []testCase
	for p := -1; p < len(passwords); p++ {
		for k := -1; k < len(priv); k++ {
			want := "credential"
			if p < 0 || k < 0 {
				want = "admission"
			} else if p == k && p < slots {
				want = "ok"
			}
			cases = append(cases, testCase{p, k, want})
			t.Run(fmt.Sprintf("password%d-key%d-%s", p, k, want), func(t *testing.T) {
				var f credential.Factors
				if p >= 0 {
					f.Password = prepared[p]
				}
				if k >= 0 {
					f.Private = priv[k]
				}
				keys, e := OpenKeys(sp.Limiter, ins, f, sp.Policy)
				switch want {
				case "ok":
					if e != nil {
						t.Fatal(e)
					}
					defer keys.Clear()
					st := newMemStage()
					if _, e = Extract(ctx, bytes.NewReader(out.Bytes()), ins, keys, nil, admitTo(st)); e != nil {
						t.Fatal(e)
					}
					sameContent(t, src, st)
				case "credential":
					if !errors.Is(e, credential.ErrCredential) || len(keys.Meta) != 0 || len(keys.Data) != 0 {
						t.Fatal("wrong failure class or keys returned", e)
					}
				case "admission":
					if !errors.Is(e, credential.ErrAdmission) || len(keys.Meta) != 0 || len(keys.Data) != 0 {
						t.Fatal("wrong failure class or keys returned", e)
					}
				}
			})
		}
	}
	t.Run("slot-quota", func(t *testing.T) {
		p := sp.Policy
		p.MaxSlots = 2
		_, e := OpenKeys(sp.Limiter, ins, credential.Factors{Password: prepared[0], Private: priv[0]}, p)
		if !errors.Is(e, credential.ErrAdmission) {
			t.Fatal(e)
		}
	})
	t.Run("aggregate-work-quota", func(t *testing.T) {
		p := sp.Policy
		p.MaxWorkKiBPasses = uint64(2 * a64.MemoryKiB * a64.Passes)
		_, e := OpenKeys(sp.Limiter, ins, credential.Factors{Password: prepared[0], Private: priv[0]}, p)
		if !errors.Is(e, credential.ErrAdmission) {
			t.Fatal(e)
		}
	})
	if dir := os.Getenv("NX2_RECOVERY_MATRIX_DIR"); dir != "" {
		if e = os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, "public-recovery.egvx"), out.Bytes(), 0600); e != nil {
			t.Fatal(e)
		}
		d := sha256.Sum256(out.Bytes())
		fixture := map[string]any{"synthetic_only": true, "signer_public": hex.EncodeToString(sig.Public()), "archive_sha256": hex.EncodeToString(d[:]), "passwords": passwords, "recipient_seeds": seeds, "listing_digest": listingDigest(src), "cases": cases}
		b, e := json.MarshalIndent(fixture, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, "matrix.json"), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
