package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func quiet(string, int) {}
func TestUnsafeNames(t *testing.T) {
	for _, s := range []string{"../evil", "a/../evil", "C:/evil", "a\\b", "/etc/a", "a//b", "AUX.txt", "COM1", "dir/abc.", "abc ", "a\x01b"} {
		if validName(s) {
			t.Errorf("accepted %q", s)
		}
	}
	if !validName("Runtime/Lib/tkinter/__init__.py") {
		t.Fatal("valid path rejected")
	}
}
func TestExtractRejectsCaseCollisionAndTraversal(t *testing.T) {
	for _, names := range [][]string{{"safe", "../outside"}, {"safe", "SAFE"}} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for _, n := range names {
			w, e := z.Create(n)
			if e != nil {
				t.Fatal(e)
			}
			w.Write([]byte("x"))
		}
		z.Close()
		if e := extract(b.Bytes(), t.TempDir(), quiet); e == nil {
			t.Fatal("unsafe archive accepted")
		}
	}
}
func TestVerifyRejectsTamperAndExtra(t *testing.T) {
	r := t.TempDir()
	f := filepath.Join(r, "file.txt")
	os.WriteFile(f, []byte("original"), 0600)
	b := []byte(digest([]byte("original")) + "  file.txt\n")
	manifestDigest = digest(b)
	os.WriteFile(filepath.Join(r, "SHA256SUMS.txt"), b, 0600)
	if e := verify(r, quiet); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(f, []byte("changed"), 0600)
	if e := verify(r, quiet); e == nil || !strings.Contains(e.Error(), "mismatch") {
		t.Fatalf("tamper not rejected: %v", e)
	}
	os.WriteFile(f, []byte("original"), 0600)
	os.WriteFile(filepath.Join(r, "extra"), []byte("x"), 0600)
	if e := verify(r, quiet); e == nil {
		t.Fatal("extra file accepted")
	}
}
func TestFullPayload(t *testing.T) {
	p := os.Getenv("VAULT_SETUP_PAYLOAD")
	if p == "" {
		t.Skip("no release payload supplied")
	}
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	r := t.TempDir()
	if e = extract(b, r, quiet); e != nil {
		t.Fatal(e)
	}
	m, e := os.ReadFile(filepath.Join(r, "SHA256SUMS.txt"))
	if e != nil {
		t.Fatal(e)
	}
	manifestDigest = digest(m)
	if e = verify(r, quiet); e != nil {
		t.Fatal(e)
	}
	engine, e := os.ReadFile(filepath.Join(r, "finalis-lab.exe"))
	if e != nil {
		t.Fatal(e)
	}
	if digest(engine) != "c9cd26167743f96ca49358b279ab7aba2f25411721ede21d77e4d1c8d01c3aab" {
		t.Fatal("qualified engine changed")
	}
	t.Log("full Windows payload extracted and hash-verified; exact qualified engine preserved")
}
