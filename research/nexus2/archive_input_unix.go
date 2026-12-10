//go:build go1.27 && (linux || darwin)

package nexus2

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

// Open only a classified regular leaf, never a named pipe for reading.
// The explicitly selected parent path must be trusted; ancestor aliases are
// permitted (notably macOS /var). Darwin retains the documented sourceNode
// pre-open classification race, unlike Linux's O_PATH classification.
func openArchiveInput(path string) (*os.File, error) {
	if path == "" {
		return nil, ErrPublic
	}
	fd, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrPublic
	}
	parent := os.NewFile(uintptr(fd), filepath.Dir(path))
	defer parent.Close()
	node, info, err := sourceNode(parent, filepath.Base(path))
	if err != nil {
		return nil, ErrPublic
	}
	defer node.Close()
	if !info.Mode().IsRegular() {
		return nil, ErrPublic
	}
	f, err := readableSource(node, info)
	if err != nil {
		return nil, ErrPublic
	}
	return f, nil
}
