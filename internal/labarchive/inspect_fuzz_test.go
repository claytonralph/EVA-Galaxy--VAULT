//go:build go1.27

package labarchive

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// A small, real, signed archive for each public synthetic mode. No secrets
// or external files are accepted. Generate once before starting fuzz workers.
func signedInspectSeed(t testing.TB, mode credential.Mode) ([]byte, [32]byte) {
	t.Helper()
	dir := t.TempDir()
	root, work := filepath.Join(dir, "source"), filepath.Join(dir, "work")
	for _, p := range []string{root, work} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "fixture.txt"), []byte("PUBLIC SYNTHETIC FUZZ FIXTURE\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mat := desktopMaterial(mode)
	signer := mat.signer(t, mat.Signer)
	path := filepath.Join(dir, "fixture.egv")
	res, err := Create(context.Background(), credential.SharedLimiter(), resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(MaxArchiveBytes)}), CreateRequest{
		Workspace: work, Destination: path, SourceRoot: root, Selected: []nexus.Entry{{Path: "fixture.txt"}}, Budget: budget,
		Params: credential.CreateParams{Mode: mode, Revision: 1, Argon: credential.ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}},
		Slots:  []credential.Factors{mat.factors(t, true, false, false)}, Policy: labPolicy(mode), Signer: signer,
	})
	if err != nil || !res.Published || len(res.Residue) != 0 {
		t.Fatalf("seed creation: %+v %v", res, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b, signer.Pin()
}

func TestSignedInspectionCorpus(t *testing.T) {
	for _, mode := range []credential.Mode{credential.Personal, credential.Quantum, credential.Fortress} {
		b, pin := signedInspectSeed(t, mode)
		got, err := Inspect(context.Background(), bytes.NewReader(b), &pin)
		if err != nil || got.Core.Mode != mode {
			t.Fatalf("valid mode %d: %v", mode, err)
		}
		wrong := pin
		wrong[0] ^= 1
		if _, err := Inspect(context.Background(), bytes.NewReader(b), &wrong); err == nil {
			t.Fatal("wrong pin accepted")
		}
		for _, offset := range []int{0, 8, 12, int(got.CapsuleOffset), len(b) - 1} {
			bad := bytes.Clone(b)
			bad[offset] ^= 1
			if _, err := Inspect(context.Background(), bytes.NewReader(bad), &pin); err == nil {
				t.Fatalf("mutation accepted at %d", offset)
			}
		}
		for _, bad := range [][]byte{b[:len(b)-1], append(bytes.Clone(b), 0)} {
			if _, err := Inspect(context.Background(), bytes.NewReader(bad), &pin); err == nil {
				t.Fatal("non-exact framing accepted")
			}
		}
	}
}

// Signed seeds reach deeper parser and signature checks than magic-only seeds.
// A successful parse must have exact canonical Core and container framing.
func FuzzInspect(f *testing.F) {
	f.Add([]byte{}, make([]byte, 32))
	f.Add([]byte(Magic), make([]byte, 32))
	f.Add([]byte("EGVARC01\xff\xff\xff\xff"), make([]byte, 32))
	for _, mode := range []credential.Mode{credential.Personal, credential.Quantum, credential.Fortress} {
		b, pin := signedInspectSeed(f, mode)
		f.Add(b, pin[:])
	}
	f.Fuzz(func(t *testing.T, data, rawPin []byte) {
		// Small corpus scope for this campaign, not a change to the format limit.
		if len(data) > 1<<20 || len(rawPin) != 32 {
			t.Skip()
		}
		var pin [32]byte
		copy(pin[:], rawPin)
		v, err := Inspect(context.Background(), bytes.NewReader(data), &pin)
		if err != nil {
			return
		}
		if v == nil || v.Core == nil || v.Pin != pin || v.CapsuleLen <= 0 || v.CapsuleOffset < 20 || v.CapsuleOffset+v.CapsuleLen+trailerBytes != int64(len(data)) {
			t.Fatal("inconsistent accepted framing")
		}
		n := int(binary.BigEndian.Uint32(data[8:12]))
		if n != len(v.CoreBytes) || !bytes.Equal(v.Core.Encode(), data[12:12+n]) {
			t.Fatal("noncanonical accepted Core")
		}
		if _, err := Inspect(context.Background(), bytes.NewReader(append(bytes.Clone(data), 0)), &pin); err == nil {
			t.Fatal("trailing bytes accepted")
		}
	})
}
