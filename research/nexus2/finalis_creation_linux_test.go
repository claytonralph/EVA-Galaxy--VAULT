//go:build go1.27 && nx2portable && finalis_lab && linux

package nexus2

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestFinalisCreateCrashChild(t *testing.T) {
	root := os.Getenv("NX2_CREATION_CRASH")
	if root == "" {
		t.Skip("child only")
	}
	ctx := context.Background()
	sample, e := filepath.Abs("../finalis/PublicSamples/LICENSE")
	if e != nil {
		t.Fatal(e)
	}
	src, e := NewFinalisPublicSource(ctx, []string{sample})
	if e != nil {
		t.Fatal(e)
	}
	plan, e := PlanArchive(ctx, src, Options{})
	if e != nil {
		t.Fatal(e)
	}
	f := guardianCrashFactors(t)
	_, e = createFinalisArchive(ctx, filepath.Join(root, "PUBLIC-NOT-CONFIDENTIAL.egvx"), plan, sealParams(t, f), signer(t), func(string) error {
		if os.Getenv("NX2_CREATION_POINT") == "before" {
			os.Exit(93)
		}
		return nil
	}, func(string) error { os.Exit(94); return nil })
	t.Fatal("expected process exit", e)
}
func TestFinalisCreationCrashRecovery(t *testing.T) {
	ctx := context.Background()
	f := guardianCrashFactors(t)
	sig := signer(t)
	const name = "PUBLIC-NOT-CONFIDENTIAL.egvx"
	for _, point := range []string{"before", "after"} {
		t.Run(point, func(t *testing.T) {
			root := t.TempDir()
			if e := os.Chmod(root, 0700); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestFinalisCreateCrashChild$")
			cmd.Env = append(os.Environ(), "NX2_CREATION_CRASH="+root, "NX2_CREATION_POINT="+point)
			out, e := cmd.CombinedOutput()
			var exit *exec.ExitError
			code := 93
			if point == "after" {
				code = 94
			}
			if !errors.As(e, &exit) || exit.ExitCode() != code {
				t.Fatalf("child %v %s", e, out)
			}
			inv, e := FinalisCreationInventory(root, name)
			if e != nil || len(inv) != 1 || (inv[0] == name) != (point == "after") {
				t.Fatal(inv, e)
			}
			candidate := inv[0]
			held, e := lockCreation(root)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = FinalisCreationInventory(root, name); e == nil {
				held.Close()
				t.Fatal("concurrent inventory admitted")
			}
			if _, _, e = RecoverFinalisArchive(ctx, root, name, candidate, true, sig.Public(), opener(t, f), DefaultCodec, Limits{}); e == nil {
				held.Close()
				t.Fatal("concurrent recovery admitted")
			}
			if e = held.Close(); e != nil {
				t.Fatal(e)
			}
			if _, _, e = RecoverFinalisArchive(ctx, root, name, "../"+candidate, true, sig.Public(), opener(t, f), DefaultCodec, Limits{}); e == nil {
				t.Fatal("path traversal admitted")
			}
			p := filepath.Join(root, candidate)
			original, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			recover := func(owner bool, pin []byte, open Opener) (Result, Summary, error) {
				return RecoverFinalisArchive(ctx, root, name, candidate, owner, pin, open, DefaultCodec, Limits{MaxLogical: 1 << 20, MaxEntries: 5})
			}
			if _, _, e = recover(false, sig.Public(), opener(t, f)); e == nil {
				t.Fatal("missing consent admitted")
			}
			if _, _, e = recover(true, make([]byte, SignerPublic), opener(t, f)); e == nil {
				t.Fatal("wrong sender admitted")
			}
			wrong := f
			wrong.open.Password = nil
			if _, _, e = recover(true, sig.Public(), opener(t, wrong)); e == nil {
				t.Fatal("missing FORTRESS password admitted")
			}
			wrong = f
			wrong.open.Private = nil
			if _, _, e = recover(true, sig.Public(), opener(t, wrong)); e == nil {
				t.Fatal("missing FORTRESS key admitted")
			}
			if point == "before" {
				if e = os.WriteFile(filepath.Join(root, name), []byte("competitor"), 0600); e != nil {
					t.Fatal(e)
				}
				if _, _, e = recover(true, sig.Public(), opener(t, f)); e == nil {
					t.Fatal("overwrite admitted")
				}
				if e = os.Remove(filepath.Join(root, name)); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(p, original[:len(original)/2], 0600); e != nil {
					t.Fatal(e)
				}
				if _, _, e = recover(true, sig.Public(), opener(t, f)); e == nil {
					t.Fatal("partial archive admitted")
				}
				if got, e := os.ReadFile(p); e != nil || len(got) != len(original)/2 {
					t.Fatal("partial changed", e)
				}
				if e = os.WriteFile(p, original, 0600); e != nil {
					t.Fatal(e)
				}
			}
			r, sum, e := recover(true, sig.Public(), opener(t, f))
			if e != nil || !r.Published || !r.Durable || len(sum.Catalogue.Entries) != 1 {
				t.Fatal(r, e)
			}
			got, e := os.ReadFile(filepath.Join(root, name))
			if e != nil || string(got) != string(original) {
				t.Fatal("published bytes changed", e)
			}
			if point == "before" {
				if _, e = os.Lstat(p); !os.IsNotExist(e) {
					t.Fatal("stage still present", e)
				}
			}
		})
	}
}
