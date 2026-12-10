package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// workspaceFinish captures the identity of the freshly created private workspace
// and its parent. Only a successful round trip may request removal. Failed or
// uncertain operations retain their evidence. This is ordinary deletion, not
// secure erasure or crash recovery; the private parent must remain stable.
func workspaceFinish(base string, cleanup bool, out io.Writer) func(*error, *bool) {
	parent, name := filepath.Dir(base), filepath.Base(base)
	original, e := os.Lstat(base)
	var root *os.Root
	if cleanup && e == nil && original.IsDir() && original.Mode()&os.ModeSymlink == 0 {
		root, e = os.OpenRoot(parent)
	}
	return func(result *error, completed *bool) {
		if root != nil {
			defer root.Close()
		}
		if !*completed || *result != nil || !cleanup {
			fmt.Fprintln(out, "Workspace retained:", base)
			return
		}
		fail := func(err error) {
			*result = errors.Join(*result, errors.New("workspace cleanup not confirmed"), err)
			fmt.Fprintln(out, "Workspace cleanup uncertain:", base)
		}
		if e != nil || root == nil {
			fail(e)
			return
		}
		current, err := root.Lstat(name)
		if err != nil || !os.SameFile(original, current) || !current.IsDir() {
			fail(err)
			return
		}
		// Refuse to remove if the visible parent no longer denotes the anchored root.
		anchored, err := root.Stat(".")
		if err != nil {
			fail(err)
			return
		}
		visible, err := os.Lstat(parent)
		if err != nil || !os.SameFile(anchored, visible) {
			fail(err)
			return
		}
		if err := root.RemoveAll(name); err != nil {
			fail(err)
			return
		}
		if _, err := root.Lstat(name); !os.IsNotExist(err) {
			fail(err)
			return
		}
		fmt.Fprintln(out, "Workspace removed:", base)
	}
}
