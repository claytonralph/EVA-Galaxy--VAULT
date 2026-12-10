//go:build linux || darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func isReparse(os.FileInfo) bool { return false }
func nativeTarget() (string, string, error) {
	host := "Linux"
	label := "Linux"
	if runtime.GOOS == "darwin" {
		host = "Darwin"
		label = "macOS"
	}
	b, e := exec.Command("/usr/bin/uname", "-m").Output()
	if e != nil {
		return "", "", e
	}
	m := strings.TrimSpace(string(b))
	arch := ""
	switch runtime.GOARCH {
	case "amd64":
		if m == "x86_64" {
			arch = "x64"
		}
	case "arm64":
		if m == "arm64" || m == "aarch64" {
			arch = "arm64"
		}
	}
	if arch == "" {
		return "", "", fmt.Errorf("architecture mismatch: %s", m)
	}
	if host == "Darwin" && arch == "x64" {
		b, e := exec.Command("/usr/sbin/sysctl", "-n", "hw.optional.arm64").Output()
		if e == nil && strings.TrimSpace(string(b)) == "1" {
			return "", "", fmt.Errorf("Rosetta is not native Intel qualification")
		}
	}
	return host, label + "-" + arch, nil
}
