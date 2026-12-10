package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

type capsuleStreamWriter func([]byte) (int, error)

func (f capsuleStreamWriter) Write(p []byte) (int, error) { return f(p) }

func TestWriteLabCapsule(t *testing.T) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	pin := sha256.Sum256(pk)
	data := bytes.Repeat([]byte("public fixture"), 90000)
	for _, name := range []string{"complete", "empty", "short-source", "extra-source", "wrong-digest", "occupied-scratch", "signer-error", "bad-signature", "scratch-corrupt", "replay-corrupt", "output-error", "cancel-before", "cancel-during", "wrong-keys", "nil-scratch"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			keys := make([]byte, 64)
			if _, err := rand.Read(keys); err != nil {
				t.Fatal(err)
			}
			defer clear(keys)
			d, m := keys[:32], keys[32:]
			if name == "wrong-keys" {
				m = d
			}
			payload := data
			if name == "empty" {
				payload = nil
			}
			entry := nexus.ContentEntry{PlannedEntry: nexus.PlannedEntry{Entry: nexus.Entry{Path: "private-fixture.txt"}, Bytes: uint64(len(payload))}, Digest: sha256.Sum256(payload)}
			budget := nexus.RestoreBudget{Entries: 1, TotalBytes: entry.Bytes, FileBytes: entry.Bytes}
			input := payload
			switch name {
			case "short-source":
				input = payload[:len(payload)-1]
			case "extra-source":
				input = append(bytes.Clone(payload), 0)
			case "wrong-digest":
				entry.Digest[0] ^= 1
			case "cancel-before":
				cancel()
			}
			f, err := os.OpenFile(filepath.Join(t.TempDir(), "scratch"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if name == "occupied-scratch" {
				if _, err := f.Write([]byte("original")); err != nil {
					t.Fatal(err)
				}
			}
			var scratch io.ReadWriteSeeker = f
			if name == "nil-scratch" {
				scratch = nil
			}
			corrupt := func() {
				t.Helper()
				if _, err := f.WriteAt([]byte{0}, 0); err != nil {
					t.Fatal(err)
				}
			}
			var output bytes.Buffer
			calls := 0
			sign := func(msg []byte) ([]byte, error) {
				if output.Len() != 0 {
					t.Fatal("output before signing")
				}
				switch name {
				case "signer-error":
					return nil, errors.New("fixture")
				case "bad-signature":
					return make([]byte, 3309), nil
				case "scratch-corrupt":
					corrupt()
				}
				return sk.SignDeterministic(msg, &mldsa.Options{Context: labContext})
			}
			dst := capsuleStreamWriter(func(p []byte) (int, error) {
				calls++
				if name == "replay-corrupt" && calls == 1 {
					corrupt()
				}
				if name == "output-error" && calls == 2 {
					return 0, io.ErrClosedPipe
				}
				if name == "cancel-during" && calls == 2 {
					cancel()
				}
				return output.Write(p)
			})
			e, err := WriteLabCapsule(ctx, bytes.NewReader(input), scratch, dst, []nexus.ContentEntry{entry}, budget, d, m, pk, sign)
			if name == "complete" || name == "empty" {
				if err != nil || e.Entries != 1 || e.Transcript.PlaintextBytes != uint64(len(payload)) {
					t.Fatal(e, err)
				}
				v, err := VerifyLabCapsule(ctx, bytes.NewReader(output.Bytes()), d, m, &pin, budget)
				if err != nil || v != e {
					t.Fatal(v, err)
				}
				if _, err := InspectLabCapsule(ctx, bytes.NewReader(output.Bytes()), &pin, MaxLabInspectionBytes); err != nil {
					t.Fatal(err)
				}
				parent := t.TempDir()
				res, err := RestoreLabCapsule(ctx, bytes.NewReader(output.Bytes()), d, m, &pin, budget, parent, "restored")
				if err != nil || !res.Published {
					t.Fatal(res, err)
				}
				got, err := os.ReadFile(filepath.Join(res.Directory, entry.Path))
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatal(err, len(got))
				}
				if bytes.Contains(output.Bytes(), []byte(entry.Path)) {
					t.Fatal("public metadata")
				}
				return
			}
			if err == nil || e != (BundleEvidence{}) {
				t.Fatal(e, err)
			}
			switch name {
			case "replay-corrupt", "output-error", "cancel-during":
				if calls == 0 {
					t.Fatal("missing replay test")
				}
			default:
				if calls != 0 || output.Len() != 0 {
					t.Fatal("output before complete verification")
				}
			}
			if name == "occupied-scratch" {
				got, err := os.ReadFile(f.Name())
				if err != nil || string(got) != "original" {
					t.Fatal("existing scratch changed", err)
				}
			}
		})
	}
}
