//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// Read the public corpus produced by the independent research checkpoint or
// a new generator invocation. Unlike regeneration alone, this checks every
// stored archive, outcome class and logical listing digest. Not a substitute
// for a fresh independent Python implementation replay.
func TestReplayArchiveVectors(t *testing.T) {
	dir := os.Getenv("NX2_REPLAY_VECTORS_DIR")
	if dir == "" {
		t.Skip("set NX2_REPLAY_VECTORS_DIR to public synthetic vector corpus")
	}
	if DefaultCodec == nil {
		t.Skip("complete corpus requires tagged codec build")
	}
	raw, e := os.ReadFile(filepath.Join(dir, "vectors.json"))
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		SignerPublic string    `json:"signer_public"`
		Cases        []vecCase `json:"cases"`
	}
	if e = json.Unmarshal(raw, &v); e != nil || len(v.Cases) == 0 {
		t.Fatal("invalid vector manifest", e)
	}
	pin, e := hex.DecodeString(v.SignerPublic)
	if e != nil || !bytes.Equal(pin, signer(t).Public()) {
		t.Fatal("not public NX2 fixture signer")
	}
	seen := map[string]bool{}
	for _, c := range v.Cases {
		if !filepath.IsLocal(filepath.FromSlash(c.File)) || filepath.ToSlash(filepath.Dir(filepath.FromSlash(c.File))) != "archives" || seen[c.File] {
			t.Fatal("invalid/duplicate corpus path", c.File)
		}
		seen[c.File] = true
		t.Run(filepath.Base(c.File), func(t *testing.T) {
			p := filepath.Join(dir, filepath.FromSlash(c.File))
			st, e := os.Stat(p)
			if e != nil || !st.Mode().IsRegular() || st.Size() > 16<<20 {
				t.Fatal("invalid fixture", e)
			}
			a, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			var f credential.Factors
			if c.Password != "" {
				f.Password = pw(t, c.Password)
			}
			if c.RecipientSeed != "" {
				seed, e := hex.DecodeString(c.RecipientSeed)
				if e != nil {
					t.Fatal(e)
				}
				f.Private, e = hpke.MLKEM768X25519().NewPrivateKey(seed)
				if e != nil {
					t.Fatal(e)
				}
			}
			ctx := context.Background()
			got := "ok"
			stage := newMemStage()
			ins, e := Inspect(ctx, bytes.NewReader(a), uint64(len(a)), pin)
			if e == nil {
				var k Keys
				k, e = OpenKeys(limiter(t), ins, f, policy(credential.Mode(c.Mode)))
				if e == nil {
					defer k.Clear()
					_, e = Extract(ctx, bytes.NewReader(a), ins, k, DefaultCodec, admitTo(stage))
				}
			}
			switch {
			case e == nil:
			case errors.Is(e, ErrPublic):
				got = "public"
			case errors.Is(e, credential.ErrAdmission):
				got = "admission"
			case errors.Is(e, credential.ErrCredential):
				got = "credential"
			case errors.Is(e, ErrContent):
				got = "content"
			case errors.Is(e, ErrCodec):
				got = "codec"
			default:
				t.Fatal("unexpected error", e)
			}
			if got != c.Expect {
				t.Fatalf("want %s, got %s (%v)", c.Expect, got, e)
			}
			if got == "ok" {
				if c.ListingDigest == "" || listingDigest(&memSource{files: stage.files, dirs: stage.dirs}) != c.ListingDigest {
					t.Fatal("logical listing digest mismatch")
				}
			}
		})
	}
	t.Logf("replayed %d public archive vectors", len(seen))
}
