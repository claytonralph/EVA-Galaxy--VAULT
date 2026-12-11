//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
)

func cleanRuntimeEnv(root string) []string {
	var env []string
	for _, v := range os.Environ() {
		k, _, _ := strings.Cut(v, "=")
		k = strings.ToUpper(k)
		if strings.HasPrefix(k, "PYTHON") || k == "TCLLIBPATH" || k == "TCL_LIBRARY" || k == "TK_LIBRARY" {
			continue
		}
		env = append(env, v)
	}
	return append(env, "TCL_LIBRARY="+filepath.Join(root, "Runtime", "tcl", "tcl8.6"), "TK_LIBRARY="+filepath.Join(root, "Runtime", "tcl", "tk8.6"))
}
