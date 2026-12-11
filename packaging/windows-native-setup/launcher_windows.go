//go:build windows && !setup

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

const setupMode = false

func targetDir() (string, error) { p, e := os.Executable(); return filepath.Dir(p), e }
func perform(root string, progress func(string, int)) (string, error) {
	if e := verify(root, progress); e != nil {
		return "", e
	}
	progress("Opening EVA-GALAXY VAULT...", 95)
	// The native launcher itself is a Windows GUI executable. Hide the bundled
	// console interpreter but retain stderr in a separate diagnostic log.
	log, e := os.CreateTemp("", "EVA-VAULT-STARTUP-*.log")
	if e != nil {
		return "", e
	}
	defer log.Close()
	cmd := exec.Command(filepath.Join(root, "Runtime", "python.exe"), "-I", "-S", "-B", filepath.Join(root, "desktop.py"))
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.Env = cleanRuntimeEnv(root)
	if e = cmd.Start(); e != nil {
		return "", fmt.Errorf("cannot start application: %w\nDiagnostic log: %s", e, log.Name())
	} // Keep process monitoring alive; UI hides when application starts.
	launchStarted()
	if e = cmd.Wait(); e != nil {
		return "", fmt.Errorf("application exited with an error: %w\nDiagnostic log: %s", e, log.Name())
	}
	_ = log.Close()
	_ = os.Remove(log.Name())
	return "", nil
}
