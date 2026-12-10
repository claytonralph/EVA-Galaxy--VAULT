package labarchive

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const scratchPrefix = ".eva-credential-"
const scratchMarker = "intent-v1"

// scratchSession isolates each lab operation. A crash leaves its directory as
// persistent evidence. It is not authority for automatic deletion after restart.
// A stable, private parent and exclusive ownership remain required.
type scratchSession struct {
	parent, path        string
	parentInfo, dirInfo os.FileInfo
	files               map[string]os.FileInfo
	handles             []*os.File
}

func startScratch(parent string) (*scratchSession, error) {
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return nil, os.ErrInvalid
	}
	p, err := os.Lstat(parent)
	if err != nil || !p.IsDir() || p.Mode()&os.ModeSymlink != 0 {
		return nil, os.ErrInvalid
	}
	path, err := os.MkdirTemp(parent, scratchPrefix)
	if err != nil {
		return nil, err
	}
	s := &scratchSession{parent: parent, path: path, parentInfo: p, files: make(map[string]os.FileInfo)}
	s.dirInfo, err = os.Lstat(path)
	if err != nil || !s.stable() {
		return s, os.ErrInvalid
	}
	marker, err := s.create(scratchMarker)
	if err != nil {
		return s, err
	}
	if _, err = marker.WriteString("EVA-GALAXY VAULT credential laboratory scratch v1\n"); err != nil {
		return s, err
	}
	if err = marker.Sync(); err != nil {
		return s, err
	}
	return s, nil
}

func (s *scratchSession) stable() bool {
	if s == nil || s.dirInfo == nil {
		return false
	}
	p, e := os.Lstat(s.parent)
	if e != nil || !p.IsDir() || !os.SameFile(p, s.parentInfo) {
		return false
	}
	d, e := os.Lstat(s.path)
	return e == nil && d.IsDir() && os.SameFile(d, s.dirInfo)
}

func (s *scratchSession) create(name string) (*os.File, error) {
	if !s.stable() || (name != scratchMarker && name != "scratch" && name != "capsule") {
		return nil, os.ErrInvalid
	}
	path := filepath.Join(s.path, name)
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	s.handles = append(s.handles, f)
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	s.files[name] = info
	return f, nil
}

// cleanup never traverses or recursively removes unknown contents. Any identity
// mismatch, unexpected file, or failed cleanup retains the operation directory.
func (s *scratchSession) cleanup() []string {
	if s == nil {
		return nil
	}
	var closeErr error
	for _, f := range s.handles {
		closeErr = errors.Join(closeErr, f.Close())
	}
	if closeErr != nil || !s.stable() {
		return []string{s.path}
	}
	entries, e := os.ReadDir(s.path)
	if e != nil || len(entries) != len(s.files) {
		return []string{s.path}
	}
	for _, entry := range entries {
		original, ok := s.files[entry.Name()]
		current, e := os.Lstat(filepath.Join(s.path, entry.Name()))
		if !ok || e != nil || !current.Mode().IsRegular() || !os.SameFile(original, current) {
			return []string{s.path}
		}
	}
	for _, name := range []string{"scratch", "capsule", scratchMarker} {
		if original, ok := s.files[name]; ok {
			path := filepath.Join(s.path, name)
			current, e := os.Lstat(path)
			if !s.stable() || e != nil || !os.SameFile(original, current) || os.Remove(path) != nil {
				return []string{s.path}
			}
		}
	}
	if !s.stable() || os.Remove(s.path) != nil {
		return []string{s.path}
	}
	return nil
}

// ListScratchResidue reports potential interrupted operations, including an
// incomplete intent. Entries may be active or foreign; none is deleted.
func ListScratchResidue(parent string) ([]string, error) {
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return nil, os.ErrInvalid
	}
	info, e := os.Lstat(parent)
	if e != nil || !info.IsDir() {
		return nil, os.ErrInvalid
	}
	entries, e := os.ReadDir(parent)
	if e != nil {
		return nil, e
	}
	var out []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), scratchPrefix) {
			out = append(out, filepath.Join(parent, entry.Name()))
		}
	}
	return out, nil
}
