//go:build go1.27 && windows

package nexus2

import (
	"context"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNX2DestinationJunctionRefusal(t *testing.T) {
	f := modeFixtures(t)[1]
	dir := t.TempDir()
	out := t.TempDir()
	target := t.TempDir()
	archive := writeArchive(t, dir, f, fixtureSource(), Options{})
	sentinel := filepath.Join(target, "sentinel.txt")
	if e := os.WriteFile(sentinel, []byte("untouched"), 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(out, "junction")
	cmd := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target)
	if output, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("junction setup failed: %v %s", e, output)
	}
	defer os.Remove(link)
	j, e := resource.OpenLifecycleJournal(filepath.Join(dir, "junction.vj01"))
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	if _, e = ExtractFile(context.Background(), archive, out, "junction", signer(t).Public(), opener(t, f), nil, Limits{}, j); e == nil {
		t.Fatal("destination junction accepted")
	}
	data, e := os.ReadFile(sentinel)
	if e != nil || string(data) != "untouched" {
		t.Fatal("junction target changed", e)
	}
	names, e := os.ReadDir(target)
	if e != nil || len(names) != 1 {
		t.Fatal("junction target modified", e)
	}
}
