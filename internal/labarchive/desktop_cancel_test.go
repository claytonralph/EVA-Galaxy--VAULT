//go:build go1.27

package labarchive

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDesktopCancelIsNotTamper is the regression test for the Prototype.8
// finding (NEXUS II check, 7 December 2026): with --control-stdin, end of
// input means cancel; a cancelled inspect or reopen of a VALID fixture was
// reported as "fixture identity or selected mode mismatch" or "authenticated
// declared mode or archive digest mismatch". It must be reported as a
// cancellation, while real mode mismatches are still reported as such.
func TestDesktopCancelIsNotTamper(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns the fixture engine")
	}
	if os.Getenv("VAULT_DESKTOP_PHASE") != "" {
		t.Skip("child")
	}
	var runCancel func(phase, mode string, keepStdinOpen bool, cancelAfter time.Duration) string
	dir := filepath.Join(t.TempDir(), "EVA-PUBLIC-DEMO-CANCEL")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(phase, mode string, keepStdinOpen bool) string { return runCancel(phase, mode, keepStdinOpen, 0) }

	runCancel = func(phase, mode string, keepStdinOpen bool, cancelAfter time.Duration) string {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDesktopFixture$", "-test.v")
		cmd.Env = append(os.Environ(), "VAULT_DESKTOP_PHASE="+phase, "VAULT_DESKTOP_DIR="+dir, "VAULT_DESKTOP_MODE="+mode,
			"VAULT_DESKTOP_CONTROL=1", "VAULT_DESKTOP_OUTPUT=")
		var stdin io.WriteCloser
		if keepStdinOpen {
			stdin, _ = cmd.StdinPipe()
		}
		var out strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if cancelAfter > 0 && stdin != nil {
			go func() { time.Sleep(cancelAfter); io.WriteString(stdin, "cancel\n") }()
		}
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Minute):
			cmd.Process.Kill()
			t.Fatal("fixture engine timed out")
		}
		if stdin != nil {
			stdin.Close()
		}
		return out.String()
	}
	if out := run("create", "PERSONAL", true); !strings.Contains(out, "PUBLIC FIXTURE CREATED") {
		t.Fatal("create:", out)
	}
	// With the control channel closed the engine races cancellation against
	// completion; completing first is legitimate. The property is that a run
	// is either completed or reported as cancelled, never as a mismatch.
	cancelled := 0
	for i := 0; i < 6; i++ {
		for _, phase := range []string{"inspect", "reopen"} {
			out := run(phase, "PERSONAL", false)
			if strings.Contains(out, "mismatch") {
				t.Fatalf("%s with closed control channel misreported as mismatch:\n%s", phase, out)
			}
			switch {
			case strings.Contains(out, "archive operation cancelled; nothing published"):
				cancelled++
			case strings.Contains(out, "PUBLIC INSPECTION") || strings.Contains(out, "PUBLIC FIXTURE REOPENED"):
			case phase == "reopen" && strings.Contains(out, "restore destination already exists"):
				// an earlier reopen completed and published; still not a misreport
			default:
				t.Fatalf("%s: unexpected outcome:\n%s", phase, out)
			}
		}
	}
	if cancelled == 0 {
		t.Fatal("no cancellation observed in 12 runs; the regression was not exercised")
	}
	t.Logf("%d of 12 closed-channel runs were cancelled; none misreported", cancelled)
	// Cancels that land during snapshot/restore (after accounting began).
	late := 0
	for _, d := range []time.Duration{20, 40, 60, 80} {
		if _, err := os.Lstat(filepath.Join(dir, "restored-public")); err == nil {
			break
		}
		out := runCancel("reopen", "PERSONAL", true, d*time.Millisecond)
		if strings.Contains(out, "mismatch") || strings.Contains(out, "accounting retained") {
			t.Fatalf("late cancel at %dms:\n%s", d, out)
		}
		if strings.Contains(out, "archive operation cancelled") && strings.Contains(out, "AUTHENTICATED DECLARED MODE") {
			late++
		}
	}
	t.Logf("%d late (post-accounting) cancellations exercised", late)
	// A certain cancellation must not retain accounting: the folder stays usable.
	if out := run("recover", "PERSONAL", true); !strings.Contains(out, "pending=0 retained=0") {
		t.Fatal("cancellation retained accounting:", out)
	}
	if _, err := os.Lstat(filepath.Join(dir, "restored-public")); os.IsNotExist(err) {
		if out := run("reopen", "PERSONAL", true); !strings.Contains(out, "PUBLIC FIXTURE REOPENED") {
			t.Fatal("reopen after cancellations refused:", out)
		}
	}
	if out := run("inspect", "QUANTUM", true); !strings.Contains(out, "fixture identity or selected mode mismatch") {
		t.Fatal("real mode mismatch no longer reported:", out)
	}
	if out := run("inspect", "PERSONAL", true); !strings.Contains(out, "PUBLIC INSPECTION") {
		t.Fatal("valid inspect failed:", out)
	}
}
