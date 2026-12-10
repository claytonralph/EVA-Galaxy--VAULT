package monolith

// GUARDIAN V laboratory adapter. No publication or credential authority. The
// parent and journal must be exclusively controlled by one trusted owner;
// os.Root confinement is defence in depth, not a hostile-writer guarantee.
import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

var ErrDiskStage = errors.New("monolith lab: disk staging or ownership failure")

type diskEntry struct {
	info   os.FileInfo
	size   uint64
	digest [32]byte
}
type diskStage struct {
	ctx              context.Context
	parent, root     *os.Root
	name             string
	identity         os.FileInfo
	entries          map[string]diskEntry
	order            []string
	limits           LogicalLimits
	total, remaining uint64
	file             *os.File
	current          string
	digest           hash.Hash
	failure          error
	cleaned          bool
	abortErr         error
	closeUncertain   error
}

// A non-nil stage on creation failure is deliberately retained for accounting.
func newDiskStage(ctx context.Context, parent string, lim LogicalLimits) (*diskStage, error) {
	return newNamedDiskStage(ctx, parent, lim, "")
}

func newNamedDiskStage(ctx context.Context, parent string, lim LogicalLimits, name string) (*diskStage, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || lim.Entries == 0 || lim.Entries > MaxEntriesLab || lim.FileBytes > lim.TotalBytes {
		return nil, ErrDiskStage
	}
	before, e := os.Lstat(parent)
	if e != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, ErrDiskStage
	}
	p, e := os.OpenRoot(parent)
	if e != nil {
		return nil, e
	}
	observed, e := p.Stat(".")
	if e != nil || !os.SameFile(before, observed) {
		p.Close()
		return nil, ErrDiskStage
	}
	if name == "" {
		var token [16]byte
		if _, e = rand.Read(token[:]); e != nil {
			p.Close()
			return nil, e
		}
		name = ".eva-monolith-" + hex.EncodeToString(token[:])
	} else if len(name) != len(".eva-monolith-")+32 || !strings.HasPrefix(name, ".eva-monolith-") {
		p.Close()
		return nil, ErrDiskStage
	} else if _, e := hex.DecodeString(strings.TrimPrefix(name, ".eva-monolith-")); e != nil {
		p.Close()
		return nil, ErrDiskStage
	}
	if e = p.Mkdir(name, 0700); e != nil {
		p.Close()
		return nil, e
	}
	s := &diskStage{ctx: ctx, parent: p, name: name, entries: make(map[string]diskEntry), limits: lim}
	s.identity, e = p.Lstat(name)
	if e != nil || !s.identity.IsDir() || s.identity.Mode()&os.ModeSymlink != 0 {
		return s, ErrDiskStage
	}
	s.root, e = p.OpenRoot(name)
	if e != nil {
		return s, e
	}
	observed, e = s.root.Stat(".")
	if e != nil || !os.SameFile(s.identity, observed) {
		return s, ErrDiskStage
	}
	return s, nil
}
func (s *diskStage) fail(e error) error {
	if s.failure == nil {
		s.failure = e
	}
	return s.failure
}
func (s *diskStage) ready() error {
	if s.cleaned || s.root == nil {
		return ErrDiskStage
	}
	if s.failure != nil {
		return s.failure
	}
	if e := s.ctx.Err(); e != nil {
		return s.fail(e)
	}
	return nil
}
func (s *diskStage) same(name string, expected os.FileInfo) bool {
	i, e := s.root.Lstat(filepath.FromSlash(name))
	return e == nil && expected != nil && i.Mode()&os.ModeSymlink == 0 && os.SameFile(i, expected) && i.Mode().Type() == expected.Mode().Type()
}
func (s *diskStage) admit(path string) error {
	if e := s.ready(); e != nil {
		return e
	}
	if s.file != nil || !validPath(path) || uint64(len(s.entries)) >= s.limits.Entries {
		return s.fail(ErrDiskStage)
	}
	if _, ok := s.entries[path]; ok {
		return s.fail(ErrDiskStage)
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		p := path[:i]
		d, ok := s.entries[p]
		if !ok || d.info == nil || !d.info.IsDir() || !s.same(p, d.info) {
			return s.fail(ErrDiskStage)
		}
	}
	return nil
}
func (s *diskStage) track(path string, info os.FileInfo) {
	s.entries[path] = diskEntry{info: info}
	s.order = append(s.order, path)
}
func (s *diskStage) Directory(path string) error {
	if e := s.admit(path); e != nil {
		return e
	}
	n := filepath.FromSlash(path)
	if e := s.root.Mkdir(n, 0700); e != nil {
		return s.fail(e)
	}
	i, e := s.root.Lstat(n)
	s.track(path, i)
	if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
		return s.fail(ErrDiskStage)
	}
	return nil
}
func (s *diskStage) BeginFile(path string, size uint64) error {
	if e := s.admit(path); e != nil {
		return e
	}
	if size > s.limits.FileBytes || size > s.limits.TotalBytes-s.total {
		return s.fail(ErrDiskStage)
	}
	f, e := s.root.OpenFile(filepath.FromSlash(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return s.fail(e)
	}
	s.file = f
	s.current = path
	s.remaining = size
	s.digest = sha256.New()
	i, e := f.Stat()
	s.track(path, i)
	d := s.entries[path]
	d.size = size
	s.entries[path] = d
	if e != nil || !i.Mode().IsRegular() || !s.same(path, i) {
		return s.fail(ErrDiskStage)
	}
	return nil
}
func (s *diskStage) Write(p []byte) (int, error) {
	if e := s.ready(); e != nil {
		return 0, e
	}
	if s.file == nil || uint64(len(p)) > s.remaining {
		return 0, s.fail(ErrDiskStage)
	}
	n, e := s.file.Write(p)
	s.remaining -= uint64(n)
	s.total += uint64(n)
	s.digest.Write(p[:n])
	if e == nil && n != len(p) {
		e = io.ErrShortWrite
	}
	if e != nil {
		return n, s.fail(e)
	}
	if e = s.ctx.Err(); e != nil {
		return n, s.fail(e)
	}
	return n, nil
}
func (s *diskStage) EndFile() error {
	if e := s.ready(); e != nil {
		return e
	}
	if s.file == nil || s.remaining != 0 {
		return s.fail(ErrDiskStage)
	}
	syncErr := s.file.Sync()
	s.closeUncertain = s.file.Close()
	e := errors.Join(syncErr, s.closeUncertain)
	s.file = nil
	if e != nil {
		return s.fail(e)
	}
	d := s.entries[s.current]
	i, e := s.root.Lstat(filepath.FromSlash(s.current))
	if e != nil || !s.same(s.current, d.info) || i.Size() < 0 || uint64(i.Size()) != d.size {
		return s.fail(ErrDiskStage)
	}
	copy(d.digest[:], s.digest.Sum(nil))
	s.entries[s.current] = d
	s.current = ""
	return nil
}

// Check the complete owned tree before any cleanup. No RemoveAll: an unexpected
// entry or identity change retains the tree and its journal charge.
func (s *diskStage) inventory() error {
	if s.root == nil || s.identity == nil {
		return ErrDiskStage
	}
	i, e := s.parent.Lstat(s.name)
	if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 || !os.SameFile(i, s.identity) {
		return ErrDiskStage
	}
	expected := map[string]map[string]bool{".": {}}
	for _, path := range s.order {
		d := s.entries[path]
		if !s.same(path, d.info) {
			return ErrDiskStage
		}
		parent, base := filepath.ToSlash(filepath.Dir(filepath.FromSlash(path))), filepath.Base(filepath.FromSlash(path))
		if expected[parent] == nil {
			return ErrDiskStage
		}
		expected[parent][base] = true
		if d.info.IsDir() {
			expected[path] = map[string]bool{}
		}
	}
	for path, names := range expected {
		f, e := s.root.Open(filepath.FromSlash(path))
		if e != nil {
			return e
		}
		items, re := f.ReadDir(len(names) + 1)
		ce := f.Close()
		if (re != nil && re != io.EOF) || ce != nil || len(items) != len(names) {
			return ErrDiskStage
		}
		for _, v := range items {
			if !names[v.Name()] {
				return ErrDiskStage
			}
		}
	}
	return nil
}
func (s *diskStage) verify() error {
	if e := s.ready(); e != nil {
		return e
	}
	if s.file != nil {
		return ErrDiskStage
	}
	if e := s.inventory(); e != nil {
		return e
	}
	buf := make([]byte, 128<<10)
	defer clear(buf)
	for _, path := range s.order {
		d := s.entries[path]
		if d.info.IsDir() {
			continue
		}
		f, e := s.root.Open(filepath.FromSlash(path))
		if e != nil {
			return e
		}
		observed, statErr := f.Stat()
		if statErr != nil || !observed.Mode().IsRegular() || !os.SameFile(observed, d.info) {
			s.closeUncertain = errors.Join(s.closeUncertain, f.Close())
			return ErrDiskStage
		}
		h := sha256.New()
		var n uint64
		for {
			if e = s.ctx.Err(); e != nil {
				break
			}
			var k int
			k, e = f.Read(buf)
			n += uint64(k)
			h.Write(buf[:k])
			if n > d.size {
				e = ErrDiskStage
				break
			}
			if e == io.EOF {
				e = nil
				break
			}
			if e != nil {
				break
			}
			if k == 0 {
				e = io.ErrNoProgress
				break
			}
		}
		s.closeUncertain = errors.Join(s.closeUncertain, f.Close())
		e = errors.Join(e, s.closeUncertain)
		var got [32]byte
		copy(got[:], h.Sum(nil))
		if e != nil || n != d.size || got != d.digest {
			return errors.Join(e, ErrDiskStage)
		}
	}
	return s.inventory()
}
func (s *diskStage) Abort() error {
	if s.cleaned {
		return s.abortErr
	}
	s.cleaned = true
	s.abortErr = s.closeUncertain
	if s.file != nil {
		s.abortErr = errors.Join(s.abortErr, s.file.Close())
		s.file = nil
	}
	if s.abortErr == nil {
		s.abortErr = s.inventory()
	}
	if s.abortErr == nil {
		for i := len(s.order) - 1; i >= 0; i-- {
			p := s.order[i]
			if !s.same(p, s.entries[p].info) {
				s.abortErr = ErrDiskStage
				break
			}
			if e := s.root.Remove(filepath.FromSlash(p)); e != nil {
				s.abortErr = e
				break
			}
		}
	}
	if s.root != nil {
		s.abortErr = errors.Join(s.abortErr, s.root.Close())
	}
	if s.abortErr == nil {
		i, e := s.parent.Lstat(s.name)
		if e != nil || !os.SameFile(i, s.identity) {
			s.abortErr = ErrDiskStage
		} else {
			s.abortErr = s.parent.Remove(s.name)
		}
	}
	s.abortErr = errors.Join(s.abortErr, s.parent.Close())
	return s.abortErr
}

// DiskLab runs a private disk round trip and discards the stage. One trusted
// coordinator per journal; no competing processes, untrusted parent, or real
// credentials. Journal charges are declared logical reservations, not quotas.
type DiskLab struct {
	mu      sync.Mutex
	journal *resource.LifecycleJournal
}

func NewDiskLab(j *resource.LifecycleJournal) *DiskLab { return &DiskLab{journal: j} }

type DiskLabResult struct {
	Summary     Summary
	Retained    bool
	ResidueHint string
}

func (l *DiskLab) Validate(ctx context.Context, id resource.JournalID, charge uint64, parent string, r io.Reader, hh [32]byte, wire Limits, lim LogicalLimits, open OpenFrame, decode DecodeChunk) (result DiskLabResult, err error) {
	if l == nil || l.journal == nil || ctx == nil || charge == 0 || charge < lim.TotalBytes {
		return result, ErrDiskStage
	}
	if e := ctx.Err(); e != nil {
		return result, e
	}
	if !l.mu.TryLock() {
		return result, resource.ErrAdmission
	}
	defer l.mu.Unlock()
	snap, e := l.journal.Snapshot()
	if e != nil || snap.Pending != 0 || snap.Retained != 0 || snap.DiskBytes != 0 {
		return result, resource.ErrJournal
	}
	if e = l.journal.Begin(id, charge); e != nil {
		return result, e
	}
	// Only normal return can release the reservation. Panic or process death
	// leaves the intent pending rather than claiming cleanup.
	s, e := newDiskStage(ctx, parent, lim)
	if e == nil {
		result.Summary, e = ValidateContent(ctx, r, hh, wire, lim, open, decode, s)
		if e == nil {
			e = s.verify()
		}
	}
	var cleanup error
	if s != nil {
		cleanup = s.Abort()
		if cleanup != nil {
			result.ResidueHint = filepath.Join(parent, s.name)
		}
	}
	result.Retained = cleanup != nil
	finish := l.journal.Finish(id, !result.Retained)
	if finish != nil {
		result.Retained = true
	}
	err = errors.Join(e, ctx.Err(), cleanup, finish)
	if err != nil {
		result.Summary = Summary{}
	}
	return
}
