//go:build go1.27 && windows

package nemesis

import (
	"errors"
	"golang.org/x/sys/windows"
	"testing"
)

func nativeSymlinkUnavailable(err error) bool {
	return errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD)
}
func makeNativeFIFO(t *testing.T, path string) {
	t.Helper()
	t.Skip("POSIX FIFO does not exist on Windows; see native Windows alias and sharing tests")
}
