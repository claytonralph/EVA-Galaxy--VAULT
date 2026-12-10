//go:build go1.27 && linux

package nexus2

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// LinuxSource is a laboratory filesystem snapshot of one explicitly selected
// directory. It does not freeze a filesystem or protect against a hostile
// local writer; digest equality remains mandatory. Requires procfs and a
// stable trusted mount namespace. No operational credential route uses it.
type LinuxSource struct {
	root     string
	rootInfo os.FileInfo
	entries  []SourceEntry
	infos    map[string]os.FileInfo
}

// Open a directory chain using descriptors, refusing symlinks in every part.
func sourceDir(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrSource
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrSource
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		next, e := unix.Openat(fd, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, ErrSource
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}
func sourceNode(parent *os.File, name string) (*os.File, os.FileInfo, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, ErrSource
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
		f.Close()
		return nil, nil, ErrSource
	}
	if !info.IsDir() {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Nlink != 1 {
			f.Close()
			return nil, nil, ErrSource
		}
	}
	return f, info, nil
}
func sameSourceInfo(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Ctim == y.Ctim && x.Nlink == y.Nlink
}

// Reopen a classified descriptor rather than its mutable pathname. No device
// or FIFO is opened for I/O before classification.
func readableSource(f *os.File, info os.FileInfo) (*os.File, error) {
	r, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return nil, ErrSource
	}
	i, e := r.Stat()
	if e != nil || !sameSourceInfo(info, i) {
		r.Close()
		return nil, ErrSource
	}
	return r, nil
}
func scanLinuxSource(ctx context.Context, root string) (*LinuxSource, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrCancelled
	}
	r, err := sourceDir(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	ri, err := r.Stat()
	if err != nil {
		return nil, ErrSource
	}
	s := &LinuxSource{root: root, rootInfo: ri, infos: map[string]os.FileInfo{}}
	keys := map[string]bool{}
	var walk func(*os.File, os.FileInfo, string) error
	walk = func(d *os.File, info os.FileInfo, prefix string) error {
		rd, err := readableSource(d, info)
		if err != nil {
			return err
		}
		defer rd.Close()
		for {
			if ctx.Err() != nil {
				return ErrCancelled
			}
			es, e := rd.ReadDir(1)
			if e == io.EOF && len(es) == 0 {
				break
			}
			if e != nil || len(es) != 1 {
				return ErrSource
			}
			name := es[0].Name()
			path := name
			if prefix != "" {
				path = prefix + "/" + name
			}
			if !ValidPath(path) || len(s.entries) >= MaxEntries {
				return ErrSource
			}
			key := CollisionKey(path)
			if keys[key] {
				return ErrSource
			}
			keys[key] = true
			f, i, e := sourceNode(d, name)
			if e != nil {
				return e
			}
			se := SourceEntry{Path: path, Dir: i.IsDir()}
			if !se.Dir {
				if i.Size() < 0 {
					f.Close()
					return ErrSource
				}
				se.Size = uint64(i.Size())
			}
			s.entries = append(s.entries, se)
			s.infos[path] = i
			if se.Dir {
				e = walk(f, i, path)
			}
			f.Close()
			if e != nil {
				return e
			}
		}
		after, e := d.Stat()
		if e != nil || !sameSourceInfo(info, after) {
			return ErrSource
		}
		return nil
	}
	if err = walk(r, ri, ""); err != nil {
		return nil, err
	}
	sort.Slice(s.entries, func(i, j int) bool { return s.entries[i].Path < s.entries[j].Path })
	return s, nil
}
func NewLinuxSource(ctx context.Context, root string) (*LinuxSource, error) {
	return scanLinuxSource(ctx, root)
}
func (s *LinuxSource) Entries() ([]SourceEntry, error) {
	if s == nil {
		return nil, ErrSource
	}
	return append([]SourceEntry(nil), s.entries...), nil
}
func (s *LinuxSource) Recheck(ctx context.Context) error {
	if s == nil {
		return ErrSource
	}
	fresh, e := scanLinuxSource(ctx, s.root)
	if e != nil {
		return e
	}
	if !sameSourceInfo(s.rootInfo, fresh.rootInfo) || len(s.entries) != len(fresh.entries) {
		return ErrSource
	}
	for i, v := range s.entries {
		if v != fresh.entries[i] || !sameSourceInfo(s.infos[v.Path], fresh.infos[v.Path]) {
			return ErrSource
		}
	}
	return nil
}
func (s *LinuxSource) Open(path string) (io.ReadCloser, error) {
	if s == nil || !ValidPath(path) || s.infos[path] == nil || s.infos[path].IsDir() {
		return nil, ErrSource
	}
	r, e := sourceDir(s.root)
	if e != nil {
		return nil, e
	}
	i, e := r.Stat()
	if e != nil || !sameSourceInfo(s.rootInfo, i) {
		r.Close()
		return nil, ErrSource
	}
	parts := strings.Split(path, "/")
	for n, part := range parts {
		f, i, e := sourceNode(r, part)
		r.Close()
		if e != nil {
			return nil, e
		}
		expected := s.infos[strings.Join(parts[:n+1], "/")]
		if !sameSourceInfo(expected, i) {
			f.Close()
			return nil, ErrSource
		}
		r = f
	}
	rd, e := readableSource(r, s.infos[path])
	r.Close()
	if e != nil {
		return nil, e
	}
	return &checkedSourceFile{File: rd, info: s.infos[path]}, nil
}

type checkedSourceFile struct {
	*os.File
	info os.FileInfo
}

func (f *checkedSourceFile) Close() error {
	i, e := f.Stat()
	c := f.File.Close()
	if e != nil || c != nil || !sameSourceInfo(f.info, i) {
		return ErrSource
	}
	return nil
}
