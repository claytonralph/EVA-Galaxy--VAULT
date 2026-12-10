package nexus

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// LabScratchResult reports temporary scratch residue separately from output.
// A nonempty path is a diagnostic hint, not authority to delete it.
type LabScratchResult struct {
	Output         LabOutputResult
	ScratchResidue string
}

// LabScratchBuilder is a synchronous trusted lab callback. Scratch is for
// provisional ciphertext only. It supports append writes and rewind/end seeks.
// No callback may retain handles or use them concurrently.
type LabScratchBuilder func(context.Context, []ContentEntry, func(io.Writer) error, io.ReadWriteSeeker, io.Writer) error

// ArchiveStreamWithScratch owns a private temporary scratch file on the same
// destination parent. Both scratch and output ceilings are charged before
// staging. Scratch is closed and removed before final verification/publication.
// The existing trusted stable directory and complete verifier contracts apply.
// No credential routes or crash-recovery deletion are provided.
func (s *JournaledStaging) ArchiveStreamWithScratch(ctx context.Context, id resource.JournalID, costs LabLifecycleCosts, root string, selected []Entry, destination string, budget LabArchiveBudget, scratchLimit int64, build LabScratchBuilder, verify func(context.Context, io.Reader) error) (result LabScratchResult, reconcile func() error, err error) {
	if build == nil || verify == nil || !filepath.IsAbs(destination) || filepath.Clean(destination) != destination || scratchLimit <= 0 || scratchLimit > MaxLabOutputBytes || budget.OutputBytes <= 0 || budget.OutputBytes > MaxLabOutputBytes || budget.Source.TotalBytes > MaxLabStageBytes || costs.DiskBytes < uint64(scratchLimit)+uint64(budget.OutputBytes) {
		return result, nil, errLabOutput
	}
	release, err := s.begin(ctx, id, costs)
	if err != nil {
		return result, nil, err
	}
	defer release()
	result, clear, err := s.capacity.archiveScratch(ctx, costs, root, selected, destination, budget, scratchLimit, build, verify)
	reconcile, err = s.finish(id, result.ScratchResidue != "" || result.Output.Residue != "", clear, err)
	return
}

func (s *StagingCapacity) archiveScratch(ctx context.Context, costs LabLifecycleCosts, root string, selected []Entry, destination string, budget LabArchiveBudget, scratchLimit int64, build LabScratchBuilder, verify func(context.Context, io.Reader) error) (result LabScratchResult, reconcile func() error, err error) {
	parent := filepath.Dir(destination)
	release, err := s.acquire(ctx, parent, costs)
	if err != nil {
		return result, nil, err
	}
	defer release()
	finish, clear, err := s.pool.ReserveLifecycle(ctx, resource.Budget{MemoryBytes: costs.MemoryBytes, DiskBytes: costs.DiskBytes, WorkUnits: budget.Source.TotalBytes + uint64(budget.OutputBytes) + uint64(scratchLimit)})
	if err != nil {
		return result, nil, err
	}
	completed := false
	defer func() {
		retain := !completed || result.ScratchResidue != "" || result.Output.Residue != ""
		finish(retain)
		if retain {
			reconcile = clear
		}
	}()
	result.Output, err = RunLabStreamArchiveOperation(ctx, s.inner, root, selected, destination, budget, func(c context.Context, entries []ContentEntry, consume func(io.Writer) error, dst io.Writer) error {
		var e error
		result.ScratchResidue, e = withLabScratch(c, parent, scratchLimit, func(scratch io.ReadWriteSeeker) error { return build(c, entries, consume, scratch, dst) })
		return e
	}, verify)
	completed = true
	return
}

func withLabScratch(ctx context.Context, parent string, limit int64, run func(io.ReadWriteSeeker) error) (residue string, err error) {
	p, err := captureLabParentInfo(parent)
	if err != nil || ctx.Err() != nil {
		return "", errLabOutput
	}
	f, err := os.CreateTemp(parent, ".eva-scratch-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	info, statErr := f.Stat()
	w := &labScratch{ctx: ctx, file: f, limit: limit}
	defer func() {
		w.closed = true
		closeErr := f.Close()
		currentParent, pe := captureLabParentInfo(parent)
		current, fe := os.Lstat(name)
		if statErr != nil || closeErr != nil || pe != nil || fe != nil || !os.SameFile(p, currentParent) || !os.SameFile(info, current) {
			residue = name
			err = errors.Join(err, closeErr, errLabOutput)
			return
		}
		if e := os.Remove(name); e != nil {
			residue = name
			err = errors.Join(err, e)
		}
	}()
	if statErr != nil || !info.Mode().IsRegular() {
		return "", errLabOutput
	}
	err = run(w)
	return "", errors.Join(err, w.failure, ctx.Err())
}

// labScratch enforces a logical file-length limit and sticky errors. It never
// exposes the file handle or permits sparse seeks/overwrites. Not an OS quota.
type labScratch struct {
	ctx              context.Context
	file             *os.File
	limit, size, pos int64
	failure          error
	closed           bool
}

func (s *labScratch) ready() error {
	if s.closed {
		return errLabOutput
	}
	if s.failure == nil {
		s.failure = s.ctx.Err()
	}
	return s.failure
}
func (s *labScratch) Write(p []byte) (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	if s.pos != s.size || int64(len(p)) > s.limit-s.size {
		s.failure = errLabOutput
		return 0, s.failure
	}
	n, err := s.file.Write(p)
	s.pos += int64(n)
	s.size += int64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = s.ctx.Err()
	}
	s.failure = err
	return n, err
}
func (s *labScratch) Read(p []byte) (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	n, err := s.file.Read(p)
	if int64(n) > s.size-s.pos {
		s.failure = errLabOutput
		return 0, s.failure
	}
	s.pos += int64(n)
	if err == io.EOF && s.pos != s.size {
		err = io.ErrUnexpectedEOF
	}
	if err == nil || err == io.EOF {
		if e := s.ctx.Err(); e != nil {
			err = e
		}
	}
	if err != io.EOF {
		s.failure = err
	}
	return n, err
}
func (s *labScratch) Seek(offset int64, whence int) (int64, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	if offset != 0 || (whence != io.SeekStart && whence != io.SeekEnd) {
		s.failure = errLabOutput
		return 0, s.failure
	}
	want := int64(0)
	if whence == io.SeekEnd {
		want = s.size
	}
	n, err := s.file.Seek(offset, whence)
	if err == nil && n != want {
		err = errLabOutput
	}
	if err == nil {
		err = s.ctx.Err()
	}
	s.failure = err
	if err == nil {
		s.pos = n
	}
	return n, err
}
