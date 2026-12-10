//go:build go1.27 && (linux || windows || darwin)

package nexus2

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

var guardianCrashMACKey = [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32} // public test key only

func guardianCrashFactors(t *testing.T) modeFixture {
	k, e := hpke.MLKEM768X25519().NewPrivateKey(bytes.Repeat([]byte{0x71}, 32))
	if e != nil {
		t.Fatal(e)
	}
	p := pw(t, "public GUARDIAN deterministic crash password")
	return modeFixture{mode: credential.Fortress, create: credential.Factors{Password: p, Recipient: k.PublicKey()}, open: credential.Factors{Password: p, Private: k}}
}
func TestGuardianCrashChild(t *testing.T) {
	root := os.Getenv("NX2_GUARDIAN_CRASH")
	if root == "" {
		t.Skip("child only")
	}
	f := guardianCrashFactors(t)
	_, _, e := extractFileGuardian(context.Background(), filepath.Join(root, "fixture.egvx"), filepath.Join(root, "out"), "restored", signer(t).Public(), opener(t, f), DefaultCodec, Limits{}, func(s *FSStage) error {
		if os.Getenv("NX2_GUARDIAN_POINT") == "before" {
			os.Exit(91)
		}
		return s.publishWithParentSync(func(string) error { os.Exit(92); return nil })
	}, guardianCrashMACKey)
	t.Fatal("expected process exit", e)
}

func TestGuardianNX2CrashAndReconciliation(t *testing.T) {
	ctx := context.Background()
	f := guardianCrashFactors(t)
	sample, e := filepath.Abs("../finalis/PublicSamples/LICENSE")
	if e != nil {
		t.Fatal(e)
	}
	want, e := os.ReadFile(sample)
	if e != nil {
		t.Fatal(e)
	}
	src, e := NewFinalisPublicSource(ctx, []string{sample})
	if e != nil {
		t.Fatal(e)
	}
	for _, point := range []string{"before", "after"} {
		t.Run(point, func(t *testing.T) {
			root := t.TempDir()
			archive := writeArchive(t, root, f, src, Options{})
			parent := filepath.Join(root, "out")
			if e := os.Mkdir(parent, 0700); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestGuardianCrashChild$")
			cmd.Env = append(os.Environ(), "NX2_GUARDIAN_CRASH="+root, "NX2_GUARDIAN_POINT="+point)
			output, e := cmd.CombinedOutput()
			var exit *exec.ExitError
			code := 91
			if point == "after" {
				code = 92
			}
			if !errors.As(e, &exit) || exit.ExitCode() != code {
				t.Fatalf("child: %v %s", e, output)
			}
			s, e := OpenExistingGuardian(parent, guardianCrashMACKey)
			if e != nil {
				t.Fatal(e)
			}
			st, e := s.Status()
			if e != nil || !st.IntentPresent || !st.Prepared || st.Accounting.Pending != 1 || st.StagePresent != (point == "before") || st.DestinationPresent != (point == "after") {
				t.Fatal(st, e)
			}
			if other, e := OpenExistingGuardian(parent, guardianCrashMACKey); e == nil {
				other.Close()
				t.Fatal("concurrent lock admitted")
			}
			s.Close()
			if r, _, e := ExtractFileGuardian(ctx, archive, parent, "another", signer(t).Public(), opener(t, f), DefaultCodec, Limits{}, guardianCrashMACKey); e == nil || r.Published {
				t.Fatal("new transaction admitted with unresolved intent")
			}
			s, e = OpenExistingGuardian(parent, guardianCrashMACKey)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			// Re-derive expected fingerprint from a fresh fully signed and decrypted archive pass.
			raw, e := os.ReadFile(archive)
			if e != nil {
				t.Fatal(e)
			}
			ins, e := Inspect(ctx, bytes.NewReader(raw), uint64(len(raw)), signer(t).Public())
			if e != nil {
				t.Fatal(e)
			}
			keys, e := opener(t, f)(ins)
			if e != nil {
				t.Fatal(e)
			}
			defer keys.Clear()
			sum, e := Extract(ctx, bytes.NewReader(raw), ins, keys, DefaultCodec, admitTo(newMemStage()))
			if e != nil {
				t.Fatal(e)
			}
			binding, e := GuardianArchiveBinding(ins)
			if e != nil {
				t.Fatal(e)
			}
			fp, e := GuardianFingerprint(sum.Catalogue)
			if e != nil {
				t.Fatal(e)
			}
			if e = s.ReconcilePublished(ctx, st.ID, true); e == nil {
				t.Fatal("fixture-only recovery accepted NX2 receipt")
			}
			if e = s.ReconcileNX2Published(ctx, st.ID, false, fp, binding, ValidPath, CollisionKey); e == nil {
				t.Fatal("missing consent")
			}
			if point == "before" {
				if e = s.ReconcileNX2Published(ctx, st.ID, true, fp, binding, ValidPath, CollisionKey); e == nil {
					t.Fatal("unpublished tree reconciled")
				}
				if _, e = os.Stat(filepath.Join(parent, st.Stage, "LICENSE")); e != nil {
					t.Fatal("stage lost", e)
				}
				return
			}
			p := filepath.Join(parent, "restored", "LICENSE")
			got, e := os.ReadFile(p)
			if e != nil || !bytes.Equal(got, want) {
				t.Fatal("incorrect content", e)
			}
			bad := fp
			bad.Digest[0] ^= 1
			if e = s.ReconcileNX2Published(ctx, st.ID, true, bad, binding, ValidPath, CollisionKey); e == nil {
				t.Fatal("different signed content accepted")
			}
			// A corrupt prepared record is rejected even when the published files match.
			receipt := filepath.Join(parent, ".eva-nx2-transaction")
			receiptBytes, e := os.ReadFile(receipt)
			if e != nil {
				t.Fatal(e)
			}
			corrupt := bytes.Clone(receiptBytes)
			corrupt[len(corrupt)-1] ^= 1
			if e = os.WriteFile(receipt, corrupt, 0600); e != nil {
				t.Fatal(e)
			}
			if _, e = s.Status(); e == nil {
				t.Fatal("corrupt keyed receipt accepted")
			}
			if e = os.WriteFile(receipt, receiptBytes, 0600); e != nil {
				t.Fatal(e)
			}
			extra := filepath.Join(parent, "restored", "extra.txt")
			if e = os.WriteFile(extra, []byte("extra"), 0600); e != nil {
				t.Fatal(e)
			}
			if e = s.ReconcileNX2Published(ctx, st.ID, true, fp, binding, ValidPath, CollisionKey); e == nil {
				t.Fatal("extra file accepted")
			}
			if e = os.Remove(extra); e != nil {
				t.Fatal(e)
			}
			badBinding := binding
			badBinding[0] ^= 1
			if e = s.ReconcileNX2Published(ctx, st.ID, true, fp, badBinding, ValidPath, CollisionKey); e == nil {
				t.Fatal("wrong archive binding accepted")
			}
			got[0] ^= 1
			if e = os.WriteFile(p, got, 0600); e != nil {
				t.Fatal(e)
			}
			if e = s.ReconcileNX2Published(ctx, st.ID, true, fp, binding, ValidPath, CollisionKey); e == nil {
				t.Fatal("modified content accepted")
			}
			if e = os.WriteFile(p, want, 0600); e != nil {
				t.Fatal(e)
			}
			if e = s.ReconcileNX2Published(ctx, st.ID, true, fp, binding, ValidPath, CollisionKey); e != nil {
				t.Fatal(e)
			}
			st, e = s.Status()
			if e != nil || st.IntentPresent || st.Accounting.DiskBytes != 0 {
				t.Fatal(st, e)
			}
			got, e = os.ReadFile(p)
			if e != nil || !bytes.Equal(got, want) {
				t.Fatal("reconciliation deleted content", e)
			}
		})
	}
}

func TestGuardianNX2NormalModes(t *testing.T) {
	ctx := context.Background()
	for _, f := range modeFixtures(t) {
		t.Run(map[credential.Mode]string{credential.Personal: "PERSONAL", credential.Quantum: "QUANTUM", credential.Fortress: "FORTRESS"}[f.mode], func(t *testing.T) {
			a := writeArchive(t, t.TempDir(), f, fixtureSource(), Options{Pad: true})
			p := t.TempDir()
			r, st, e := ExtractFileGuardian(ctx, a, p, "restored", signer(t).Public(), opener(t, f), DefaultCodec, Limits{})
			if e != nil || !r.Published || st.IntentPresent || st.Accounting.DiskBytes != 0 {
				t.Fatal(r, st, e)
			}
			if _, e = os.Stat(filepath.Join(p, ".eva-nx2-transaction")); !os.IsNotExist(e) {
				t.Fatal("clean receipt remains", e)
			}
			if _, e = OpenExistingGuardian(t.TempDir()); e == nil {
				t.Fatal("unrelated parent admitted")
			}
		})
	}
}
