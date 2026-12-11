//go:build windows && setup

package main

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const setupMode = true

//go:embed payload.zip
var payload []byte
var payloadDigest string
var launcherDigest string

func targetDir() (string, error) {
	p, e := knownFolder(localAppData)
	if e != nil {
		return "", e
	}
	return filepath.Join(p, "Programs", "VTM Labs", "EVA-GALAXY VAULT 2.0"), nil
}
func makeParent(p string) error {
	if _, e := os.Lstat(p); e == nil {
		return safePath(p)
	} else if !os.IsNotExist(e) {
		return e
	}
	if e := makeParent(filepath.Dir(p)); e != nil {
		return e
	}
	if e := os.Mkdir(p, 0700); e != nil {
		return e
	}
	return safePath(p)
}
func checkLauncher(root string) error {
	p := filepath.Join(root, "VAULT.exe")
	if e := safeEntry(p); e != nil {
		return e
	}
	b, e := os.ReadFile(p)
	if e != nil {
		return e
	}
	if digest(b) != launcherDigest {
		return fmt.Errorf("launcher SHA-256 mismatch")
	}
	return nil
}
func perform(root string, progress func(string, int)) (string, error) {
	if digest(payload) != payloadDigest {
		return "", fmt.Errorf("installer payload SHA-256 mismatch")
	}
	parent := filepath.Dir(root)
	if e := makeParent(parent); e != nil {
		return "", e
	}
	if _, e := os.Lstat(root); e == nil {
		if e = verify(root, progress); e != nil {
			return "", fmt.Errorf("existing installation was not changed: %w", e)
		}
		if e = checkLauncher(root); e != nil {
			return "", e
		}
		return shortcuts(root), nil
	} else if !os.IsNotExist(e) {
		return "", e
	}
	stage, e := os.MkdirTemp(parent, ".vault-install-")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(stage)
	if e = extract(payload, stage, progress); e != nil {
		return "", e
	}
	progress("Verifying installed files...", 78)
	if e = verify(stage, progress); e != nil {
		return "", e
	}
	if e = checkLauncher(stage); e != nil {
		return "", e
	}
	// Run bundled Python and Tk on the actual native system before publishing installation.
	progress("Checking bundled Python and graphical runtime...", 88)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, filepath.Join(stage, "Runtime", "python.exe"), "-I", "-S", "-B", "-c", "import tkinter as t; r=t.Tk(); r.withdraw(); r.update_idletasks(); r.destroy(); print('Tk OK')")
	c.Dir = stage
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	c.Env = cleanRuntimeEnv(stage)
	out, e := c.CombinedOutput()
	if e != nil {
		return "", fmt.Errorf("bundled GUI runtime check failed: %w\n%s", e, out)
	}
	progress("Completing installation...", 95)
	if e = os.Rename(stage, root); e != nil {
		return "", e
	}
	return shortcuts(root), nil
}
func shortcuts(root string) string {
	var failures string
	for _, g := range []guid{desktopFolder, programsFolder} {
		p, e := knownFolder(g)
		if e == nil {
			name := filepath.Join(p, "EVA-GALAXY VAULT 2.0.lnk")
			if _, exists := os.Lstat(name); exists == nil {
				name = filepath.Join(p, "EVA-GALAXY VAULT 2.0 - App.lnk")
			}
			e = createShortcut(name, root)
		}
		if e != nil {
			failures += "\nShortcut: " + e.Error()
		}
	}
	return failures
}
