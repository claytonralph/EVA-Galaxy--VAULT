//go:build go1.27 && (linux || darwin)

package nemesis

import (
	"golang.org/x/sys/unix"
	"testing"
)

func nativeSymlinkUnavailable(error) bool { return false }
func makeNativeFIFO(t *testing.T, path string) {
	t.Helper()
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
}
