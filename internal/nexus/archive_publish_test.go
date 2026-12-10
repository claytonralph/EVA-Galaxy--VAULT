package nexus

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestLabVerifiedOutput(t *testing.T) {
	ctx := context.Background()
	data := []byte("synthetic ciphertext fixture")
	for _, name := range []string{"success", "existing", "invalid", "partial", "oversized", "cancel", "admission", "late destination"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dest := filepath.Join(root, "archive.lab")
			pool := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 64})
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			limit := int64(64)
			calls := 0
			verify := func(_ context.Context, r io.Reader) error {
				calls++
				if _, err := os.Lstat(dest); !os.IsNotExist(err) {
					t.Fatal("early publication")
				}
				if pool.Used().Operations != 1 {
					t.Fatal("reservation missing")
				}
				if name == "partial" {
					return nil
				}
				got, err := io.ReadAll(r)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatal("staged bytes differ", err)
				}
				switch name {
				case "invalid":
					return errors.New("synthetic verifier rejection")
				case "cancel":
					cancel()
				case "late destination":
					return os.WriteFile(dest, []byte("original"), 0600)
				}
				return nil
			}
			switch name {
			case "existing":
				if err := os.WriteFile(dest, []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				limit = 2
			case "admission":
				pool = resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 1})
			}
			result, err := PublishLabVerifiedOutput(c, pool, dest, bytes.NewReader(data), limit, verify)
			if pool.Used() != (resource.Limits{}) || result.Residue != "" {
				t.Fatal("cleanup or accounting failed", result)
			}
			got, readErr := os.ReadFile(dest)
			if name == "success" {
				if err != nil || !result.Published || result.Bytes != int64(len(data)) || calls != 1 || readErr != nil || !bytes.Equal(got, data) {
					t.Fatal(result, err, readErr)
				}
			} else {
				if err == nil || result.Published || result.Bytes != 0 {
					t.Fatal("failure published", result, err)
				}
				if name == "existing" || name == "late destination" {
					if readErr != nil || string(got) != "original" {
						t.Fatal("destination modified")
					}
				} else if !os.IsNotExist(readErr) {
					t.Fatal("unexpected destination", readErr)
				}
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if entry.Name() != "archive.lab" {
					t.Fatal("stage left behind", entry.Name())
				}
			}
		})
	}
}
