package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOutcomeAdmission(t *testing.T) {
	good := "--- PASS: TestA (0.01s)\nPASS\n"
	for _, tc := range []struct {
		name, log string
		exit      int
		want      string
	}{{"good", good, 0, "PASS"}, {"empty", "PASS\n", 0, "FAIL"}, {"wrong", "--- PASS: TestB (0s)\nPASS\n", 0, "FAIL"}, {"exit", good, 1, "FAIL"}, {"duplicate", good + good, 0, "FAIL"}, {"unexpected", "--- PASS: TestB (0s)\n" + good, 0, "FAIL"}, {"extra-terminal", good + "PASS\n", 0, "FAIL"}, {"subskip", "--- PASS: TestA (0s)\n    --- SKIP: TestA/sub (0s)\nPASS\n", 0, "INCOMPLETE"}, {"subfailure", "--- PASS: TestA (0s)\n    --- FAIL: TestA/sub (0s)\nPASS\n", 0, "FAIL"}} {
		t.Run(tc.name, func(t *testing.T) {
			if o := assess(tc.log, []string{"TestA"}, tc.exit); o.Status != tc.want {
				t.Fatalf("%+v", o)
			}
		})
	}
}
func TestPackageAdmission(t *testing.T) {
	base := t.TempDir()
	names := []string{"VERIFICATION.json", "vault-qualify", "guardian-native.test", "nx2-native.test"}
	md := map[string]any{"synthetic_only": true, "production_ready": false, "nx2_operational_route_enabled": false, "platform": "Linux-x64", "commit": strings.Repeat("a", 40)}
	data, _ := json.Marshal(md)
	var lines []string
	for _, n := range names {
		b := []byte("fixture")
		if n == "VERIFICATION.json" {
			b = data
		}
		p := filepath.Join(base, n)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		h, e := digest(p)
		if e != nil {
			t.Fatal(e)
		}
		lines = append(lines, fmt.Sprintf("%s  %s\n", h, n))
	}
	original := strings.Join(lines, "")
	mp := filepath.Join(base, "SHA256SUMS.txt")
	for _, tc := range []struct {
		name, manifest, target string
		valid                  bool
	}{{"good", original, "Linux-x64", true}, {"missing", strings.Join(lines[:3], ""), "Linux-x64", false}, {"duplicate", original + lines[0], "Linux-x64", false}, {"traversal", original + strings.Repeat("a", 64) + "  ../outside\n", "Linux-x64", false}, {"wrong-platform", original, "Windows-x64", false}} {
		t.Run(tc.name, func(t *testing.T) {
			if e := os.WriteFile(mp, []byte(tc.manifest), 0600); e != nil {
				t.Fatal(e)
			}
			_, _, _, e := verify(base, tc.target, "")
			if (e == nil) != tc.valid {
				t.Fatalf("unexpected result %v", e)
			}
		})
	}
	if e := os.WriteFile(mp, []byte(original), 0600); e != nil {
		t.Fatal(e)
	}
	extra := filepath.Join(base, "extra.py")
	if e := os.WriteFile(extra, []byte("unlisted"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := verify(base, "Linux-x64", ""); e == nil {
		t.Fatal("unlisted file accepted")
	}
	if e := os.Remove(extra); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(base, "nx2-native.test"), []byte("tampered"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := verify(base, "Linux-x64", ""); e == nil {
		t.Fatal("tampering accepted")
	}
}
func TestLimitWriter(t *testing.T) {
	w := &limitWriter{buf: make([]byte, maxLog-1)}
	n, e := w.Write([]byte("abc"))
	if n != 3 || e != nil || !w.overflow || len(w.buf) != maxLog {
		t.Fatal("output limit failed")
	}
}
func TestCleanEnv(t *testing.T) {
	t.Setenv("NX2_TEST", "yes")
	t.Setenv("VAULT_TEST", "yes")
	t.Setenv("EVA_TEST", "yes")
	t.Setenv("TITANIUM_TEST", "yes")
	got := strings.Join(cleanEnv(), "\n")
	if strings.Contains(got, "NX2_TEST=") || strings.Contains(got, "VAULT_TEST=") || strings.Contains(got, "EVA_TEST=") || !strings.Contains(got, "TITANIUM_TEST=yes") {
		t.Fatal("environment filtering failed")
	}
}

func TestExternalEvidenceOutput(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "app")
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal(e)
	}
	if e := externalOutput(base, filepath.Join(base, "report")); e == nil {
		t.Fatal("in-package output accepted")
	}
	if e := externalOutput(base, filepath.Join(root, "report")); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(root, "alias")
	if e := os.Symlink(base, alias); e == nil {
		if e := externalOutput(base, filepath.Join(alias, "report")); e == nil {
			t.Fatal("aliased output accepted")
		}
	}
}
