//go:build go1.27 && windows

package nexus2

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/winfs"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// WindowsSource is an isolated NTFS laboratory candidate. It refuses reparse
// points, named streams and multiply linked files. Ancestor handles disallow
// delete sharing during traversal; file handles disallow write/delete sharing
// during reads. It is not a filesystem snapshot or a hostile-writer boundary.
// Local fixed NTFS only; native qualification is mandatory before acceptance.
type WindowsSource struct {
	root      string
	rootStamp winSourceStamp
	entries   []SourceEntry
	stamps    map[string]winSourceStamp
}

type winSourceStamp struct {
	volume, indexHigh, indexLow, attrs, links uint32
	size, write, change, creation             uint64
}

func (s winSourceStamp) dir() bool { return s.attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 }
func winSourceIdentity(h windows.Handle) (winSourceStamp, error) {
	var s winSourceStamp
	typ, e := windows.GetFileType(h)
	if e != nil || typ != windows.FILE_TYPE_DISK {
		return s, fmt.Errorf("%w: file type: %v (%d)", ErrSource, e, typ)
	}
	var i windows.ByHandleFileInformation
	if e = windows.GetFileInformationByHandle(h, &i); e != nil {
		return s, fmt.Errorf("%w: handle information: %v", ErrSource, e)
	}
	if i.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_OFFLINE) != 0 {
		return s, ErrSource
	}
	if i.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && i.NumberOfLinks != 1 {
		return s, ErrSource
	}
	b, e := winfs.Basic(h)
	if e != nil {
		return s, fmt.Errorf("%w: basic information: %v", ErrSource, e)
	}
	if b.Attributes != i.FileAttributes {
		return s, ErrSource
	}
	s = winSourceStamp{volume: i.VolumeSerialNumber, indexHigh: i.FileIndexHigh, indexLow: i.FileIndexLow, attrs: i.FileAttributes, links: i.NumberOfLinks, size: uint64(i.FileSizeHigh)<<32 | uint64(i.FileSizeLow), write: b.Write, change: b.Change, creation: b.Creation}
	return s, nil
}

// FILE_STREAM_INFO has a 24-byte fixed prefix. Only the unnamed data stream
// is allowed. A directory can have no data stream. Any unsupported query,
// truncation or additional stream fails closed (including overlarge lists).
func winUnnamedStream(b []byte, dir bool) bool {
	if len(b) < 24 {
		return false
	}
	next, n := binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:])
	if next != 0 || n != 14 || int(n) > len(b)-24 {
		return false
	}
	for i, c := range []byte("::$DATA") {
		if binary.LittleEndian.Uint16(b[24+i*2:]) != uint16(c) {
			return false
		}
	}
	return !dir || binary.LittleEndian.Uint64(b[8:]) == 0
}
func winCheckStreams(h windows.Handle, dir bool) error {
	b, e := winfs.Streams(h)
	if e != nil {
		if dir && errors.Is(e, windows.ERROR_HANDLE_EOF) {
			return nil
		}
		return fmt.Errorf("%w: stream information: %v", ErrSource, e)
	}
	if !winUnnamedStream(b, dir) {
		return ErrSource
	}
	return nil
}
func winOpenSource(path string, dir, streams bool) (*os.File, winSourceStamp, error) {
	var zero winSourceStamp
	p, e := extendedLocalPath(path)
	if e != nil {
		return nil, zero, ErrSource
	}
	u, e := windows.UTF16PtrFromString(p)
	if e != nil {
		return nil, zero, ErrSource
	}
	share := uint32(windows.FILE_SHARE_READ)
	if dir {
		share |= windows.FILE_SHARE_WRITE
	}
	h, e := windows.CreateFile(u, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if e != nil {
		return nil, zero, fmt.Errorf("%w: CreateFile: %v", ErrSource, e)
	}
	s, e := winSourceIdentity(h)
	if e == nil && s.dir() != dir {
		e = ErrSource
	}
	if e == nil && streams {
		e = winCheckStreams(h, dir)
	}
	if e != nil {
		windows.CloseHandle(h)
		return nil, zero, e
	}
	return os.NewFile(uintptr(h), path), s, nil
}
func closeWinChain(chain []*os.File) {
	for i := len(chain) - 1; i >= 0; i-- {
		_ = chain[i].Close()
	}
}
func winSourceChain(root string) (chain []*os.File, stamp winSourceStamp, err error) {
	if _, e := extendedLocalPath(root); e != nil {
		return nil, stamp, ErrSource
	}
	drive := filepath.VolumeName(root) + `\`
	u, e := windows.UTF16PtrFromString(drive)
	if e != nil || windows.GetDriveType(u) != windows.DRIVE_FIXED {
		return nil, stamp, ErrSource
	}
	defer func() {
		if err != nil {
			closeWinChain(chain)
			chain = nil
		}
	}()
	f, base, e := winOpenSource(drive, true, false)
	if e != nil {
		return nil, stamp, e
	}
	chain = append(chain, f)
	var fs [32]uint16
	if e = windows.GetVolumeInformationByHandle(windows.Handle(f.Fd()), nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); e != nil || windows.UTF16ToString(fs[:]) != "NTFS" {
		return chain, stamp, fmt.Errorf("%w: fixed NTFS handle: %v (%s)", ErrSource, e, windows.UTF16ToString(fs[:]))
	}
	stamp = base
	current := drive
	for _, part := range strings.Split(strings.TrimPrefix(root, drive), `\`) {
		if part == "" {
			continue
		}
		if !ValidComponent(part) || strings.ContainsRune(part, '\uFFFD') {
			return chain, stamp, ErrSource
		}
		current = filepath.Join(current, part)
		f, s, e := winOpenSource(current, true, false)
		if e != nil {
			return chain, stamp, e
		}
		chain = append(chain, f)
		if s.volume != base.volume {
			return chain, stamp, ErrSource
		}
		stamp = s
	}
	if e = winCheckStreams(windows.Handle(chain[len(chain)-1].Fd()), true); e != nil {
		return chain, stamp, e
	}
	return chain, stamp, nil
}
func scanWindowsSource(ctx context.Context, root string) (*WindowsSource, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrCancelled
	}
	chain, base, e := winSourceChain(root)
	if e != nil {
		return nil, e
	}
	defer closeWinChain(chain)
	s := &WindowsSource{root: root, rootStamp: base, stamps: map[string]winSourceStamp{}}
	keys := map[string]bool{}
	var walk func(*os.File, winSourceStamp, string) error
	walk = func(d *os.File, stamp winSourceStamp, prefix string) error {
		for {
			if ctx.Err() != nil {
				return ErrCancelled
			}
			es, e := d.ReadDir(1)
			if e == io.EOF && len(es) == 0 {
				break
			}
			if e != nil || len(es) != 1 {
				return ErrSource
			}
			name := es[0].Name()
			p := name
			if prefix != "" {
				p = prefix + "/" + name
			}
			if !ValidPath(p) || strings.ContainsRune(name, '\uFFFD') || len(s.entries) >= MaxEntries {
				return ErrSource
			}
			key := CollisionKey(p)
			if keys[key] {
				return ErrSource
			}
			keys[key] = true
			f, st, e := winOpenSource(filepath.Join(root, filepath.FromSlash(p)), es[0].IsDir(), true)
			if e != nil {
				return e
			}
			if st.volume != base.volume {
				f.Close()
				return ErrSource
			}
			se := SourceEntry{Path: p, Dir: st.dir()}
			if !se.Dir {
				se.Size = st.size
			}
			s.entries = append(s.entries, se)
			s.stamps[p] = st
			if se.Dir {
				e = walk(f, st, p)
			}
			f.Close()
			if e != nil {
				return e
			}
		}
		after, e := winSourceIdentity(windows.Handle(d.Fd()))
		if e != nil || after != stamp || winCheckStreams(windows.Handle(d.Fd()), true) != nil {
			return ErrSource
		}
		return nil
	}
	if e = walk(chain[len(chain)-1], base, ""); e != nil {
		return nil, e
	}
	sort.Slice(s.entries, func(i, j int) bool { return s.entries[i].Path < s.entries[j].Path })
	return s, nil
}
func NewWindowsSource(ctx context.Context, root string) (*WindowsSource, error) {
	return scanWindowsSource(ctx, root)
}
func (s *WindowsSource) Entries() ([]SourceEntry, error) {
	if s == nil {
		return nil, ErrSource
	}
	return append([]SourceEntry(nil), s.entries...), nil
}
func (s *WindowsSource) Recheck(ctx context.Context) error {
	if s == nil {
		return ErrSource
	}
	f, e := scanWindowsSource(ctx, s.root)
	if e != nil {
		return e
	}
	if f.rootStamp != s.rootStamp || len(f.entries) != len(s.entries) {
		return ErrSource
	}
	for i, v := range s.entries {
		if v != f.entries[i] || s.stamps[v.Path] != f.stamps[v.Path] {
			return ErrSource
		}
	}
	return nil
}
func (s *WindowsSource) Open(path string) (io.ReadCloser, error) {
	if s == nil || !ValidPath(path) {
		return nil, ErrSource
	}
	expected, ok := s.stamps[path]
	if !ok || expected.dir() {
		return nil, ErrSource
	}
	chain, base, e := winSourceChain(s.root)
	if e != nil {
		return nil, e
	}
	defer func() { closeWinChain(chain) }()
	if base != s.rootStamp {
		return nil, ErrSource
	}
	parts := strings.Split(path, "/")
	for i := range parts {
		p := strings.Join(parts[:i+1], "/")
		last := i == len(parts)-1
		want, ok := s.stamps[p]
		if !ok {
			return nil, ErrSource
		}
		f, st, e := winOpenSource(filepath.Join(s.root, filepath.FromSlash(p)), !last, true)
		if e != nil {
			return nil, e
		}
		if st != want {
			f.Close()
			return nil, ErrSource
		}
		if last {
			return &checkedWinSource{File: f, stamp: st}, nil
		}
		chain = append(chain, f)
	}
	return nil, ErrSource
}

type checkedWinSource struct {
	*os.File
	stamp winSourceStamp
}

func (f *checkedWinSource) Close() error {
	h := windows.Handle(f.Fd())
	st, e := winSourceIdentity(h)
	streams := winCheckStreams(h, false)
	c := f.File.Close()
	if e != nil || streams != nil || c != nil || st != f.stamp {
		return ErrSource
	}
	return nil
}
