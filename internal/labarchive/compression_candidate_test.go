//go:build c1lab && linux && cgo && go1.27

package labarchive

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/research/compression"
)

// Wrap an isolated C1 envelope as a synthetic file in unchanged EGVARC01.
// This does not add a format flag or an operational extraction route.
func TestC1AuthenticatedSyntheticRoundTrip(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		mode credential.Mode
	}{{"PERSONAL", credential.Personal}, {"QUANTUM", credential.Quantum}, {"FORTRESS", credential.Fortress}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			source := filepath.Join(dir, "source")
			work := filepath.Join(dir, "work")
			for _, p := range []string{source, work} {
				if e := os.Mkdir(p, 0700); e != nil {
					t.Fatal(e)
				}
			}
			original := bytes.Repeat([]byte("PUBLIC C1 compression fixture only\n"), 32768)
			encoded, e := compression.Encode(ctx, original, compression.Options{Compress: true, Pad: true})
			if e != nil {
				t.Fatal(e)
			}
			if len(encoded) >= len(original)/10 {
				t.Fatal("expected actual compression")
			}
			if e = os.WriteFile(filepath.Join(source, "public.c1"), encoded, 0600); e != nil {
				t.Fatal(e)
			}
			mat := newMaterial(tc.mode)
			signer := mat.signer(t, mat.Signer)
			archive := filepath.Join(dir, "archive.egv")
			lim := credential.SharedLimiter()
			pool := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(MaxArchiveBytes)})
			result, e := Create(ctx, lim, pool, CreateRequest{Workspace: work, Destination: archive, SourceRoot: source, Selected: []nexus.Entry{{Path: "public.c1"}}, Budget: budget, Params: credential.CreateParams{Mode: tc.mode, Revision: 1, Argon: credential.ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}}, Slots: []credential.Factors{mat.factors(t, true, false, false)}, Policy: labPolicy(tc.mode), Signer: signer})
			if e != nil || !result.Published || len(result.Residue) != 0 {
				t.Fatalf("create: %v %+v", e, result)
			}
			bad, e := os.ReadFile(archive)
			if e != nil {
				t.Fatal(e)
			}
			bad[len(bad)-1] ^= 1
			badPath := filepath.Join(dir, "tampered.egv")
			if e = os.WriteFile(badPath, bad, 0600); e != nil {
				t.Fatal(e)
			}
			_, e = Open(ctx, lim, OpenRequest{Archive: badPath, Pin: signer.Pin(), Factors: mat.factors(t, false, false, false), Policy: labPolicy(tc.mode), Budget: budget, Parent: dir, Name: "bad-restore"})
			if e == nil {
				t.Fatal("tampered archive opened")
			}
			if _, e = os.Stat(filepath.Join(dir, "bad-restore")); !os.IsNotExist(e) {
				t.Fatal("bad restore published")
			}
			pub, e := Open(ctx, lim, OpenRequest{Archive: archive, Pin: signer.Pin(), Factors: mat.factors(t, false, false, false), Policy: labPolicy(tc.mode), Budget: budget, Parent: dir, Name: "restored"})
			if e != nil || !pub.Published {
				t.Fatalf("restore: %v %+v", e, pub)
			}
			restored, e := os.ReadFile(filepath.Join(dir, "restored", "public.c1"))
			if e != nil || !bytes.Equal(restored, encoded) {
				t.Fatal("authenticated envelope differs", e)
			}
			decoded, e := compression.DecodeAuthenticatedBatch(ctx, [][]byte{restored}, compression.LaboratoryLimits())
			if e != nil || !bytes.Equal(decoded[0], original) {
				t.Fatal("logical fixture differs", e)
			}
			t.Logf("public fixture bytes=%d envelope bytes=%d signed archive bytes=%d", len(original), len(encoded), result.Bytes)
		})
	}
}
