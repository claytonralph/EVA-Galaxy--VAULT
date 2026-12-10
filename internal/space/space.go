// Package space provides read-only laboratory disk-capacity observations.
// A successful observation does not reserve space or establish volume identity.
package space

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
)

var (
	ErrObservation = errors.New("disk capacity observation unavailable")
	ErrCapacity    = errors.New("insufficient observed disk capacity")
	ErrDemand      = errors.New("invalid declared disk demand")
)

// Demand separates temporary output, assessed overhead and a safety margin.
// These are declared bytes, not measured allocations. Final files and retained
// residue already occupying the volume are reflected in the OS observation.
type Demand struct {
	StagingBytes  uint64
	OverheadBytes uint64
	MarginBytes   uint64
}

type Report struct {
	AvailableBytes uint64
	RequiredBytes  uint64
}

func (d Demand) required() (uint64, error) {
	if d.StagingBytes == 0 || d.OverheadBytes > math.MaxUint64-d.StagingBytes {
		return 0, ErrDemand
	}
	n := d.StagingBytes + d.OverheadBytes
	if d.MarginBytes > math.MaxUint64-n {
		return 0, ErrDemand
	}
	return n + d.MarginBytes, nil
}

func blocksToBytes(blocks, size uint64) (uint64, error) {
	if size == 0 || blocks > math.MaxUint64/size {
		return 0, ErrObservation
	}
	return blocks * size, nil
}

// Check observes bytes available to the calling process under an existing,
// absolute, trusted stable directory. It rejects a final-component symlink,
// but does not establish a hostile-path sandbox or detect mount replacement.
// The result is a point-in-time advisory observation, not an admission lease.
// Callers must still handle short writes, concurrent allocation and cleanup.
// Cancellation is cooperative; a blocking OS call cannot be interrupted here.
func Check(ctx context.Context, parent string, d Demand) (Report, error) {
	return check(ctx, parent, d, availableBytes)
}

func check(ctx context.Context, parent string, d Demand, observe func(string) (uint64, error)) (Report, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(parent) || observe == nil {
		return Report{}, ErrObservation
	}
	required, err := d.required()
	if err != nil {
		return Report{}, err
	}
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return Report{}, ErrObservation
	}
	available, err := observe(parent)
	if err != nil || ctx.Err() != nil {
		return Report{}, ErrObservation
	}
	r := Report{AvailableBytes: available, RequiredBytes: required}
	if available < required {
		return r, ErrCapacity
	}
	return r, nil
}
