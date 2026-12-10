package labarchive

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestScratchClean(t *testing.T) {
	p := t.TempDir()
	s, e := startScratch(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"scratch", "capsule"} {
		f, e := s.create(n)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.WriteString("synthetic ciphertext"); e != nil {
			t.Fatal(e)
		}
	}
	if left, e := ListScratchResidue(p); e != nil || len(left) != 1 {
		t.Fatal(left, e)
	}
	if left := s.cleanup(); len(left) != 0 {
		t.Fatal(left)
	}
	if left, e := ListScratchResidue(p); e != nil || len(left) != 0 {
		t.Fatal(left, e)
	}
}
func TestScratchUnknownPreserved(t *testing.T) {
	p := t.TempDir()
	s, e := startScratch(p)
	if e != nil {
		t.Fatal(e)
	}
	foreign := filepath.Join(s.path, "foreign")
	if e = os.WriteFile(foreign, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if left := s.cleanup(); len(left) != 1 {
		t.Fatal(left)
	}
	if b, e := os.ReadFile(foreign); e != nil || string(b) != "keep" {
		t.Fatal(e)
	}
}
func TestScratchReplacementPreserved(t *testing.T) {
	p := t.TempDir()
	s, e := startScratch(p)
	if e != nil {
		t.Fatal(e)
	}
	// Move the entire directory while its marker is open (not supported on every Windows FS).
	moved := s.path + "-old"
	if e = os.Rename(s.path, moved); e != nil {
		s.cleanup()
		t.Skip(e)
	}
	if e = os.Mkdir(s.path, 0700); e != nil {
		t.Fatal(e)
	}
	if left := s.cleanup(); len(left) != 1 {
		t.Fatal(left)
	}
	if _, e = os.Stat(s.path); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(moved, scratchMarker)); e != nil {
		t.Fatal(e)
	}
}
func TestScratchIncompleteIntentReported(t *testing.T) {
	p := t.TempDir()
	path := filepath.Join(p, scratchPrefix+"incomplete")
	if e := os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	left, e := ListScratchResidue(p)
	if e != nil || len(left) != 1 || left[0] != path {
		t.Fatal(left, e)
	}
	if _, e = os.Stat(path); e != nil {
		t.Fatal(e)
	}
}

func TestScratchInterruptedProcess(t *testing.T) {
	if p := os.Getenv("EVA_SCRATCH_TEST_CHILD"); p != "" {
		s, e := startScratch(p)
		if e != nil {
			t.Fatal(e)
		}
		f, e := s.create("scratch")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.WriteString("synthetic ciphertext"); e != nil {
			t.Fatal(e)
		}
		if e = f.Sync(); e != nil {
			t.Fatal(e)
		}
		os.Stdout.WriteString("READY\n")
		// Stay alive until the parent terminates this process.
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		os.Exit(0)
	}
	p := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestScratchInterruptedProcess$")
	cmd.Env = append(os.Environ(), "EVA_SCRATCH_TEST_CHILD="+p)
	stdin, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	defer stdin.Close()
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	reader := bufio.NewReader(stdout)
	line, e := reader.ReadString('\n')
	if e != nil || line != "READY\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(line, e)
	}
	if e = cmd.Process.Kill(); e != nil {
		_ = cmd.Wait()
		t.Fatal(e)
	}
	_ = cmd.Wait()
	left, e := ListScratchResidue(p)
	if e != nil || len(left) != 1 {
		t.Fatal(left, e)
	}
	if b, e := os.ReadFile(filepath.Join(left[0], "scratch")); e != nil || string(b) != "synthetic ciphertext" {
		t.Fatal(e)
	}
}
