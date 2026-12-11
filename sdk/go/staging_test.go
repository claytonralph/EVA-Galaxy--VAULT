package vault

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestStagedEngineSurvivesOriginalReplacement(t *testing.T) {
	bin := os.Getenv("VAULT_ENGINE")
	if bin == "" {
		t.Skip("VAULT_ENGINE not set")
	}
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	path := filepath.Join(root, filepath.Base(bin))
	if err := os.WriteFile(path, raw, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := New(path, true)
	if err != nil {
		t.Fatal(err)
	}
	staged, cleanup, err := c.stage()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if staged == path {
		t.Fatal("original path staged")
	}
	if err := os.WriteFile(path, []byte("synthetic invalid engine replacement"), 0700); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(staged)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("staged engine changed")
	}
	// The consumer engine recognises and refuses the test-only operation.
	out, err := exec.Command(staged, "-op", "identities").Output()
	if err == nil || !bytes.Contains(out, []byte("public test operations disabled")) {
		t.Fatalf("unexpected staged engine result: %q", out)
	}
	if _, _, err := c.stage(); err == nil {
		t.Fatal("replacement passed subsequent integrity check")
	}
}
