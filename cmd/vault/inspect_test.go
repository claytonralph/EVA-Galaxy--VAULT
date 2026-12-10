package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/quantum"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/seal"
)

func cliInspectionFixture(t *testing.T) ([]byte, string) {
	t.Helper()
	ctx := context.Background()
	// Public synthetic signing fixture, not a real identity.
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	pin := sha256.Sum256(pk)
	sign := func(msg []byte) ([]byte, error) {
		return sk.SignDeterministic(msg, &mldsa.Options{Context: "EVA-GALAXY VAULT SEAL LAB 01"})
	}
	data, meta := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(meta); err != nil {
		t.Fatal(err)
	}
	capsule, err := seal.BuildLabCapsule(ctx, bytes.NewReader(nil), nil, nexus.RestoreBudget{}, data, meta, pk, sign)
	if err != nil {
		t.Fatal(err)
	}
	h := quantum.LabHeader{
		ArchiveID: sha256.Sum256([]byte("cli fixture archive")),
		Salt: sha256.Sum256([]byte("cli fixture salt")),
		Sender: pin,
		Recipients: [][32]byte{sha256.Sum256([]byte("synthetic recipient"))},
	}
	header, err := quantum.EncodeLabHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately opaque fixture slot: signed byte integrity is not key validity.
	p := quantum.LabContainerPrefix{
		Header: header, Envelopes: [][]byte{make([]byte, quantum.LabEnvelopeBytes)},
		CapsuleBytes: int64(len(capsule)), CapsuleDigest: sha256.Sum256(capsule), PublicKey: pk,
	}
	statement, err := quantum.LabEnvelopeStatement(h, p.Envelopes, p.CapsuleDigest)
	if err != nil {
		t.Fatal(err)
	}
	p.Signature, err = sign(statement)
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := quantum.EncodeLabContainerPrefix(p, seal.MaxLabQuantumCapsuleBytes, seal.MaxLabQuantumContainerBytes)
	if err != nil {
		t.Fatal(err)
	}
	return append(prefix, capsule...), hex.EncodeToString(pin[:])
}

func TestInspectionCommand(t *testing.T) {
	ctx := context.Background()
	wire, pin := cliInspectionFixture(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture.qlc1")
	if err := os.WriteFile(path, wire, 0600); err != nil {
		t.Fatal(err)
	}
	short := filepath.Join(dir, "short.qlc1")
	if err := os.WriteFile(short, wire[:len(wire)-1], 0600); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(dir, "extra.qlc1")
	if err := os.WriteFile(extra, append(bytes.Clone(wire), 0), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
	}{
		{"valid", []string{"inspect-quantum", path, pin}, 0},
		{"uppercase-pin", []string{"inspect-quantum", path, strings.ToUpper(pin)}, 0},
		{"missing-pin", []string{"inspect-quantum", path}, 2},
		{"short-pin", []string{"inspect-quantum", path, pin[:63]}, 2},
		{"nonhex-pin", []string{"inspect-quantum", path, strings.Repeat("z", 64)}, 2},
		{"zero-pin", []string{"inspect-quantum", path, strings.Repeat("0", 64)}, 2},
		{"wrong-pin", []string{"inspect-quantum", path, strings.Repeat("a", 64)}, 1},
		{"missing-file", []string{"inspect-quantum", filepath.Join(dir, "missing"), pin}, 1},
		{"directory", []string{"inspect-quantum", dir, pin}, 1},
		{"truncated", []string{"inspect-quantum", short, pin}, 1},
		{"trailing", []string{"inspect-quantum", extra, pin}, 1},
		{"unsupported", []string{"restore", path}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(ctx, tc.args, &out, &errOut); code != tc.code {
				t.Fatal(code, out.String(), errOut.String())
			}
			if tc.code != 0 {
				if out.Len() != 0 || errOut.Len() == 0 {
					t.Fatal("incorrect failure output")
				}
				return
			}
			var r inspectionReport
			if err := json.Unmarshal(out.Bytes(), &r); err != nil || errOut.Len() != 0 {
				t.Fatal(err, errOut.String())
			}
			if r.Format != "QLC1 laboratory" || r.TrustedSignature != "verified" || r.CiphertextIntegrity != "verified" || r.SenderFingerprintSHA256 != pin || r.InnerCiphertextBytes <= 0 || len(r.InnerCiphertextSHA256) != 64 || r.CredentialValidity != "not_checked" || r.Restorability != "not_established" {
				t.Fatal(r)
			}
		})
	}
	t.Run("cancelled", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		cancel()
		var out, errOut bytes.Buffer
		if code := run(c, []string{"inspect-quantum", path, pin}, &out, &errOut); code != 1 || out.Len() != 0 {
			t.Fatal(code, out.String())
		}
	})
	t.Run("input-preserved", func(t *testing.T) {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, wire) {
			t.Fatal(err)
		}
	})
}
