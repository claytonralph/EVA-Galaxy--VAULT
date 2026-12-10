//go:build go1.27 && nx2portable && finalis_lab && (linux || darwin || windows)

package nexus2

import (
	"context"
	"io"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// FINALIS public laboratory quotas. The NX2 wire limit remains independent;
// neither these quotas nor the public-data route constitute format approval.
const FinalisMaxLogical uint64 = 128 << 30
const FinalisMaxArchive uint64 = uint64(credential.NX2LabMaxChunkCount)*ChunkWire + 12 + credential.MaxHeaderBytes + TrailerBytes

// FinalisStream holds a native-admitted regular file and a stable identity
// check. No whole-file allocation or plaintext snapshot is needed.
type FinalisStream struct {
	*os.File
	size      uint64
	unchanged func(*os.File) bool
}

func OpenFinalisStream(path string, limit uint64) (*FinalisStream, error) {
	f, err := openArchiveInput(path)
	if err != nil {
		return nil, err
	}
	size, unchanged, err := finalisFileStamp(f)
	if err != nil || size > limit {
		f.Close()
		return nil, ErrPublic
	}
	return &FinalisStream{File: f, size: size, unchanged: unchanged}, nil
}
func (f *FinalisStream) Size() uint64 { return f.size }
func (f *FinalisStream) Check() error {
	if !f.unchanged(f.File) {
		return ErrSource
	}
	return nil
}
func (f *FinalisStream) Close() error {
	e := f.Check()
	c := f.File.Close()
	if e != nil {
		return e
	}
	return c
}

// FinalisPublicSource is a bounded list of explicitly selected, flat, regular
// public files. Native identity checks bracket both engine passes; NX2 also
// compares the complete logical digest between passes. Parent paths must be
// trusted and stable, as for the existing lab input admission.
type FinalisPublicSource struct {
	entries []SourceEntry
	files   map[string]finalisSelected
}
type finalisSelected struct {
	path      string
	unchanged func(*os.File) bool
}

func NewFinalisPublicSource(ctx context.Context, paths []string) (*FinalisPublicSource, error) {
	if ctx == nil || len(paths) == 0 || len(paths) > MaxEntries {
		return nil, ErrSource
	}
	s := &FinalisPublicSource{files: make(map[string]finalisSelected, len(paths))}
	seen := make(map[string]bool, len(paths))
	var total uint64
	for _, p := range paths {
		if ctx.Err() != nil {
			return nil, ErrCancelled
		}
		name := filepath.Base(p)
		key := CollisionKey(name)
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || !ValidPath(name) || seen[key] {
			return nil, ErrSource
		}
		f, e := OpenFinalisStream(p, FinalisMaxLogical-total)
		if e != nil {
			return nil, ErrSource
		}
		size := f.Size()
		stamp := f.unchanged
		if e = f.Close(); e != nil {
			return nil, ErrSource
		}
		total += size
		seen[key] = true
		s.entries = append(s.entries, SourceEntry{Path: name, Size: size})
		s.files[name] = finalisSelected{p, stamp}
	}
	return s, nil
}
func (s *FinalisPublicSource) Entries() ([]SourceEntry, error) {
	return append([]SourceEntry(nil), s.entries...), nil
}
func (s *FinalisPublicSource) Open(name string) (io.ReadCloser, error) {
	item, ok := s.files[name]
	if !ok {
		return nil, ErrSource
	}
	f, e := OpenFinalisStream(item.path, FinalisMaxLogical)
	if e != nil {
		return nil, ErrSource
	}
	if !item.unchanged(f.File) {
		f.File.Close()
		return nil, ErrSource
	}
	return f, nil
}
func (s *FinalisPublicSource) Recheck(ctx context.Context) error {
	for _, entry := range s.entries {
		if ctx.Err() != nil {
			return ErrCancelled
		}
		f, e := s.Open(entry.Path)
		if e != nil {
			return e
		}
		if e = f.Close(); e != nil {
			return e
		}
	}
	return nil
}
