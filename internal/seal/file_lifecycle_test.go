package seal

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// TestLabFileLifecycle exercises only explicitly selected synthetic fixtures.
// This is an integration test of the existing supplied-key VLC1 lab format,
// not an operational credential workflow or a production archive API.
func TestLabFileLifecycle(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dir"), 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"dir/a": []byte("public fixture"), "dir/empty": nil, "b": bytes.Repeat([]byte{7}, (1<<20)+17)}
	var total uint64
	for path, data := range files {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(path)), data, 0600); err != nil {
			t.Fatal(err)
		}
		total += uint64(len(data))
	}
	budget := nexus.RestoreBudget{Entries: 4, TotalBytes: total, FileBytes: total}
	plan, err := nexus.PlanLabSelection(ctx, root, []nexus.Entry{{Path: "dir", Directory: true}, {Path: "b"}}, budget)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := plan.LabContentManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := plan.ReadLabPayload(ctx, entries, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(payload)
	if len(entries) != 4 || uint64(len(payload)) != total {
		t.Fatal("incomplete source admission")
	}
	// Public test-only signing seed; never use for a real identity.
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	pin := sha256.Sum256(pk)
	dataKey, metaKey := make([]byte, 32), make([]byte, 32)
	defer clear(dataKey)
	defer clear(metaKey)
	if _, err := rand.Read(dataKey); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(metaKey); err != nil {
		t.Fatal(err)
	}
	wire, err := BuildLabCapsule(ctx, bytes.NewReader(payload), entries, budget, dataKey, metaKey, pk, func(msg []byte) ([]byte, error) {
		return sk.SignDeterministic(msg, &mldsa.Options{Context: labContext})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"complete", "wrong-pin", "wrong-key", "damaged", "existing", "cancelled", "admission"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "archive.lab")
			candidate := bytes.Clone(wire)
			trusted := pin
			key := dataKey
			limit := int64(len(wire))
			pool := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(limit)})
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			switch name {
			case "wrong-pin":
				trusted[0] ^= 1
			case "wrong-key":
				key = bytes.Clone(dataKey)
				key[0] ^= 1
			case "damaged":
				candidate[len(candidate)-1] ^= 1
			case "existing":
				if err := os.WriteFile(dest, []byte("preserve"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancel()
			case "admission":
				pool = resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 1})
			}
			result, err := nexus.PublishLabVerifiedOutput(c, pool, dest, bytes.NewReader(candidate), limit, func(c context.Context, r io.Reader) error {
				v, err := VerifyLabCapsule(c, r, key, metaKey, &trusted, budget)
				if err == nil && (v.Entries != len(entries) || v.Transcript.PlaintextBytes != total) {
					return errStatement
				}
				return err
			})
			if pool.Used() != (resource.Limits{}) || result.Residue != "" {
				t.Fatal("reservation or cleanup", result)
			}
			if name != "complete" {
				if err == nil || result.Published {
					t.Fatal("unexpected publication", result, err)
				}
				list, err := os.ReadDir(parent)
				if err != nil {
					t.Fatal(err)
				}
				if name == "existing" {
					got, err := os.ReadFile(dest)
					if err != nil || string(got) != "preserve" || len(list) != 1 {
						t.Fatal("existing output changed", err)
					}
				} else if len(list) != 0 {
					t.Fatal("unexpected output", list)
				}
				return
			}
			if err != nil || !result.Published || result.Bytes != limit {
				t.Fatal(result, err)
			}
			published, err := os.ReadFile(dest)
			if err != nil || !bytes.Equal(published, wire) {
				t.Fatal("published bytes differ", err)
			}
			if _, err := InspectLabCapsule(ctx, bytes.NewReader(published), &pin, MaxLabInspectionBytes); err != nil {
				t.Fatal(err)
			}
			restored, err := RestoreLabCapsule(ctx, bytes.NewReader(published), dataKey, metaKey, &pin, budget, parent, "restored")
			if err != nil || !restored.Published || restored.Residue != "" {
				t.Fatal(restored, err)
			}
			for path, want := range files {
				got, err := os.ReadFile(filepath.Join(restored.Directory, filepath.FromSlash(path)))
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("restore mismatch", path, err)
				}
			}
		})
	}
	t.Run("admitted-operation", func(t *testing.T) {
		parent := t.TempDir()
		dest := filepath.Join(parent, "archive.lab")
		const outputLimit int64 = 2 << 20
		pool := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: total + uint64(outputLimit)})
		d, m := make([]byte, 32), make([]byte, 32)
		defer clear(d)
		defer clear(m)
		if _, err := rand.Read(d); err != nil {
			t.Fatal(err)
		}
		if _, err := rand.Read(m); err != nil {
			t.Fatal(err)
		}
		result, err := nexus.RunLabArchiveOperation(ctx, pool, root, []nexus.Entry{{Path: "dir", Directory: true}, {Path: "b"}}, dest, nexus.LabArchiveBudget{Source: budget, OutputBytes: outputLimit}, func(c context.Context, e []nexus.ContentEntry, p []byte) ([]byte, error) {
			if pool.Used() != (resource.Limits{Operations: 1, Bytes: total + uint64(outputLimit)}) {
				t.Fatal("reservation missing")
			}
			return BuildLabCapsule(c, bytes.NewReader(p), e, budget, d, m, pk, func(msg []byte) ([]byte, error) {
				return sk.SignDeterministic(msg, &mldsa.Options{Context: labContext})
			})
		}, func(c context.Context, r io.Reader) error {
			v, err := VerifyLabCapsule(c, r, d, m, &pin, budget)
			if err == nil && (v.Entries != len(entries) || v.Transcript.PlaintextBytes != total) {
				return errStatement
			}
			return err
		})
		if err != nil || !result.Published || result.Residue != "" || pool.Used() != (resource.Limits{}) {
			t.Fatal(result, err)
		}
		f, err := os.Open(dest)
		if err != nil {
			t.Fatal(err)
		}
		restored, restoreErr := nexus.RunLabRestoreOperation(ctx, pool, f, nexus.LabRestoreOperationBudget{InputBytes: outputLimit, Restore: budget}, parent, "restored", func(c context.Context, r io.Reader, b nexus.RestoreBudget, p, n string) (nexus.LabTreePublication, error) {
			if pool.Used() != (resource.Limits{Operations: 1, Bytes: total + uint64(outputLimit)}) {
				t.Fatal("restore reservation missing")
			}
			return RestoreLabCapsule(c, r, d, m, &pin, b, p, n)
		})
		if pool.Used() != (resource.Limits{}) {
			t.Fatal("restore reservation leaked")
		}
		closeErr := f.Close()
		if restoreErr != nil || closeErr != nil || !restored.Published || restored.Residue != "" {
			t.Fatal(restored, restoreErr, closeErr)
		}
		for path, want := range files {
			got, err := os.ReadFile(filepath.Join(restored.Directory, filepath.FromSlash(path)))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal(path, err)
			}
		}
	})

	for path, want := range files {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("source changed", path, err)
		}
	}
}
