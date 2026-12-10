//go:build go1.27 && darwin

package nexus2

import (
	"context"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// DarwinSource is a laboratory filesystem inventory of one selected directory.
// Descriptor-relative traversal rejects symlinks, hardlinks and observed
// special files; no resource forks are accepted. Requires a stable trusted
// local namespace. A malicious writer racing the pre-open type check could
// replace a regular file with a device before open; Darwin lacks Linux O_PATH.
// Native APFS qualification and this limitation remain open review items.
type DarwinSource struct {
	root     string
	rootInfo os.FileInfo
	entries  []SourceEntry
	infos    map[string]os.FileInfo
}

// Open every directory component without following a symlink.
func sourceDir(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrSource
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrSource
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, ErrSource
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}
func sameDarwinStat(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim && a.Gen == b.Gen && a.Flags == b.Flags
}
func noResourceFork(fd int) bool {
	_, e := unix.Fgetxattr(fd, "com.apple.ResourceFork", nil)
	return e == unix.ENOATTR
}
func sourceNode(parent *os.File, name string) (*os.File, os.FileInfo, error) {
	var before, after unix.Stat_t
	if unix.Fstatat(int(parent.Fd()), name, &before, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return nil, nil, ErrSource
	}
	typ := before.Mode & unix.S_IFMT
	if typ != unix.S_IFDIR && (typ != unix.S_IFREG || before.Nlink != 1) {
		return nil, nil, ErrSource
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY
	if typ == unix.S_IFDIR {
		flags |= unix.O_DIRECTORY
	}
	fd, e := unix.Openat(int(parent.Fd()), name, flags, 0)
	if e != nil {
		return nil, nil, ErrSource
	}
	if unix.Fstat(fd, &after) != nil || !sameDarwinStat(&before, &after) || !noResourceFork(fd) {
		unix.Close(fd)
		return nil, nil, ErrSource
	}
	f := os.NewFile(uintptr(fd), name)
	i, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, nil, ErrSource
	}
	return f, i, nil
}
func sameSourceInfo(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Ctimespec == y.Ctimespec && x.Nlink == y.Nlink && x.Flags == y.Flags && x.Gen == y.Gen
}

// All descriptors already support reads; duplicate to give the consumer
// independent close ownership. A directory is traversed only once per scan.
func readableSource(f *os.File, info os.FileInfo) (*os.File, error) {
	fd, e := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if e != nil {
		return nil, ErrSource
	}
	r := os.NewFile(uintptr(fd), f.Name())
	i, e := r.Stat()
	if e != nil || !sameSourceInfo(info, i) || !noResourceFork(fd) {
		r.Close()
		return nil, ErrSource
	}
	return r, nil
}
func scanDarwinSource(ctx context.Context, root string) (*DarwinSource, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrCancelled
	}
	r, err := sourceDir(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	ri, err := r.Stat()
	if err != nil || !noResourceFork(int(r.Fd())) {
		return nil, ErrSource
	}
	s := &DarwinSource{root: root, rootInfo: ri, infos: map[string]os.FileInfo{}}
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
			if i.Sys().(*syscall.Stat_t).Dev != ri.Sys().(*syscall.Stat_t).Dev {
				f.Close()
				return ErrSource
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
		if e != nil || !sameSourceInfo(info, after) || !noResourceFork(int(d.Fd())) {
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
func NewDarwinSource(ctx context.Context, root string) (*DarwinSource, error) {
	return scanDarwinSource(ctx, root)
}
func (s *DarwinSource) Entries() ([]SourceEntry, error) {
	if s == nil {
		return nil, ErrSource
	}
	return append([]SourceEntry(nil), s.entries...), nil
}
func (s *DarwinSource) Recheck(ctx context.Context) error {
	if s == nil {
		return ErrSource
	}
	fresh, e := scanDarwinSource(ctx, s.root)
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
func (s *DarwinSource) Open(path string) (io.ReadCloser, error) {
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
	fork := noResourceFork(int(f.Fd()))
	c := f.File.Close()
	if e != nil || c != nil || !sameSourceInfo(f.info, i) || !fork {
		return ErrSource
	}
	return nil
}
