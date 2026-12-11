package main

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

var manifestDigest string

func hash(p string) (string, error) {
	f, e := os.Open(p)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return fmt.Sprintf("%x", h.Sum(nil)), e
}
func verify(root string) error {
	p := filepath.Join(root, "SHA256SUMS.txt")
	h, e := hash(p)
	if e != nil || h != manifestDigest {
		return fmt.Errorf("release manifest mismatch: %v", e)
	}
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	m := map[string]string{}
	seen := map[string]bool{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		h, n, ok := strings.Cut(s.Text(), "  ")
		if !ok || len(h) != 64 || n == "SHA256SUMS.txt" || !filepath.IsLocal(n) || strings.ContainsAny(n, "\\:\r\n") || filepath.ToSlash(filepath.Clean(n)) != n || seen[strings.ToLower(n)] {
			return fmt.Errorf("invalid manifest entry %q", n)
		}
		seen[strings.ToLower(n)] = true
		m[n] = h
	}
	if e = s.Err(); e != nil {
		return e
	}
	if len(m) == 0 {
		return fmt.Errorf("empty manifest")
	}
	e = filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("nonregular entry: %s", p)
		}
		n, e := filepath.Rel(root, p)
		if e != nil {
			return e
		}
		n = filepath.ToSlash(n)
		if n == "SHA256SUMS.txt" {
			return nil
		}
		want, ok := m[n]
		if !ok {
			return fmt.Errorf("unexpected file: %s", n)
		}
		got, e := hash(p)
		if e != nil {
			return e
		}
		if got != want {
			return fmt.Errorf("checksum failed: %s", n)
		}
		delete(m, n)
		return nil
	})
	if e != nil {
		return e
	}
	if len(m) != 0 {
		return fmt.Errorf("missing %d files", len(m))
	}
	return nil
}
func cleanEnv() []string {
	var a []string
	for _, v := range os.Environ() {
		k, _, _ := strings.Cut(v, "=")
		if strings.HasPrefix(k, "PYTHON") || strings.HasPrefix(k, "DYLD_") || strings.HasPrefix(k, "LD_") || k == "TCL_LIBRARY" || k == "TK_LIBRARY" || k == "TCLLIBPATH" || k == "BASH_ENV" || k == "ENV" {
			continue
		}
		a = append(a, v)
	}
	return a
}
func run() error {
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	exe, e = filepath.EvalSymlinks(exe)
	if e != nil {
		return e
	}
	root := filepath.Join(filepath.Dir(exe), "payload")
	if runtime.GOOS == "darwin" {
		root = filepath.Join(filepath.Dir(exe), "..", "Resources", "payload")
	}
	root = filepath.Clean(root)
	fmt.Println("VAULT 2.0: verifying application payload...")
	if e = verify(root); e != nil {
		return e
	}
	mode := "app"
	if strings.HasPrefix(filepath.Base(exe), "Install") {
		mode = "install"
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--self-test":
			mode = "test"
		case "--install":
			if runtime.GOOS == "linux" {
				mode = "install"
			}
		case "--verify-only":
			fmt.Println("Payload verified")
			return nil
		}
	}
	work, e := os.MkdirTemp("", "eva-vault-runtime-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(work)
	fmt.Println("Preparing bundled runtime...")
	tar := "/usr/bin/tar"
	c := exec.Command(tar, "-xzf", filepath.Join(root, "Runtime.tar.gz"), "-C", work)
	c.Env = cleanEnv()
	if b, e := c.CombinedOutput(); e != nil {
		return fmt.Errorf("runtime extraction: %w\n%s", e, b)
	}
	py := filepath.Join(work, "python", "bin", "python3.13")
	script := filepath.Join(root, "desktop.py")
	args := []string{"-I", "-S", "-B", script}
	if mode == "test" {
		args = []string{"-I", "-S", "-B", filepath.Join(root, "startup-check.py")}
	}
	if mode == "install" {
		args = []string{"-I", "-S", "-B", filepath.Join(root, "install.py"), exe, root}
	}
	c = exec.Command(py, args...)
	c.Dir = root
	c.Env = append(cleanEnv(), "TCL_LIBRARY="+filepath.Join(work, "python", "lib", "tcl9.0"), "TK_LIBRARY="+filepath.Join(work, "python", "lib", "tk9.0"))
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}
func main() {
	// Finder launches without a terminal. Preserve a diagnostic file on failure.
	log, e := os.CreateTemp("", "EVA-VAULT-STARTUP-*.log")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	origOut, origErr := os.Stdout, os.Stderr
	// Console diagnostics are retained when invoked from a terminal or with flags.
	interactive := len(os.Args) > 1
	if st, e := origOut.Stat(); e == nil && st.Mode()&os.ModeCharDevice != 0 {
		interactive = true
	}
	if !interactive {
		os.Stdout = log
		os.Stderr = log
	}
	e = run()
	if e == nil {
		log.Close()
		os.Remove(log.Name())
		return
	}
	fmt.Fprintln(os.Stderr, e)
	if interactive {
		fmt.Fprintln(log, e)
	}
	log.Close()
	msg := fmt.Sprintf("VAULT could not start: %v\nDiagnostic log: %s", e, log.Name())
	fmt.Fprintln(origErr, msg)
	if !interactive {
		if runtime.GOOS == "darwin" {
			_ = exec.Command("/usr/bin/osascript", "-e", `on run argv
 display dialog (item 1 of argv) with title "EVA-GALAXY VAULT" buttons {"OK"} default button "OK" with icon stop
end run`, msg).Run()
		} else {
			for _, n := range []string{"/usr/bin/zenity", "/usr/bin/kdialog", "/usr/bin/xmessage"} {
				if _, e := os.Stat(n); e == nil {
					a := []string{"--error", "--text", msg}
					if strings.HasSuffix(n, "kdialog") {
						a = []string{"--error", msg}
					}
					if strings.HasSuffix(n, "xmessage") {
						a = []string{"-center", msg}
					}
					_ = exec.Command(n, a...).Run()
					break
				}
			}
		}
	}
	os.Exit(1)
}
