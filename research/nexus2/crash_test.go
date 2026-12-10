//go:build go1.27 && linux

package nexus2

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// Child half of TestCrashDuringExtraction: extract with a journal until killed.
func TestCrashChild(t *testing.T) {
	dir := os.Getenv("NX2_CRASH_DIR")
	if dir == "" {
		t.Skip("child only")
	}
	j, err := resource.OpenLifecycleJournal(filepath.Join(dir, "nx2.vj01"))
	if err != nil {
		t.Fatal(err)
	}
	f := modeFixtures(t)[0] // PERSONAL: the fixture password is public
	_, err = ExtractFile(context.Background(), filepath.Join(dir, "fixture.egvx"), filepath.Join(dir, "out"), "restored",
		signer(t).Public(), func(ins *Inspection) (Keys, error) { return OpenKeys(limiter(t), ins, f.open, policy(f.mode)) }, nil, Limits{}, j)
	t.Log("child finished:", err)
}

// TestCrashDuringExtraction kills an extraction with SIGKILL while it is
// staging. Required outcome (specification §11.6): nothing at the
// destination, the residue is identifiable by journal ID, the journal shows a
// pending (conservatively retained) operation, the inventory deletes
// nothing, and a new extraction to the same destination still succeeds.
func TestCrashDuringExtraction(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	dir := t.TempDir()
	f := modeFixtures(t)[0]
	src := &memSource{files: map[string][]byte{}}
	for i := 0; i < 24; i++ {
		src.files["part-"+string(rune('a'+i))+".bin"] = pattern(4<<20, byte(i))
	}
	writeArchive(t, dir, f, src, Options{})
	out := filepath.Join(dir, "out")
	os.Mkdir(out, 0o700)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashChild$", "-test.v")
	cmd.Env = append(os.Environ(), "NX2_CRASH_DIR="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(60 * time.Second)
	killed := false
	for time.Now().Before(deadline) {
		res, _ := RecoveryInventory(out)
		if len(res) == 1 {
			// Wait until some file data is staged, then kill.
			ents, _ := os.ReadDir(res[0].Path)
			if len(ents) >= 3 {
				cmd.Process.Signal(syscall.SIGKILL)
				killed = true
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	cmd.Wait()
	if !killed {
		t.Fatal("child finished before it could be killed; enlarge the fixture")
	}
	if _, err := os.Lstat(filepath.Join(out, "restored")); !os.IsNotExist(err) {
		t.Fatal("partial tree visible at destination after crash")
	}
	inv, err := RecoveryInventory(out)
	if err != nil || len(inv) != 1 || inv[0].Kind != "stage" || len(inv[0].JournalID) != 32 {
		t.Fatal("inventory", inv, err)
	}
	snap, err := resource.InspectLifecycleJournal(filepath.Join(dir, "nx2.vj01"))
	if err != nil || snap.Pending != 1 {
		t.Fatal("journal after crash", snap, err)
	}
	// The inventory is read-only.
	if again, _ := RecoveryInventory(out); len(again) != 1 {
		t.Fatal("inventory changed state")
	}
	// A fresh extraction to the same name succeeds; residue is untouched.
	j, err := resource.OpenLifecycleJournal(filepath.Join(dir, "nx2.vj01"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	res, err := ExtractFile(context.Background(), filepath.Join(dir, "fixture.egvx"), out, "restored", signer(t).Public(), opener(t, f), nil, Limits{}, j)
	if err != nil || !res.Published {
		t.Fatal("re-extraction after crash", err)
	}
	if _, err := os.Stat(inv[0].Path); err != nil {
		t.Fatal("residue was deleted automatically")
	}
	names, _ := os.ReadDir(out)
	var visible []string
	for _, n := range names {
		if !strings.HasPrefix(n.Name(), ".eva-") {
			visible = append(visible, n.Name())
		}
	}
	if len(visible) != 1 || visible[0] != "restored" {
		t.Fatal("visible entries", visible)
	}
}
