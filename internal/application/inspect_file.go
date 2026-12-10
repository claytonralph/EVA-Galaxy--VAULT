package application

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

var ErrInspection = errors.New("laboratory file inspection rejected")

// InspectStableFile reads an explicitly supplied regular file without writing
// it. The trusted inspector must consume the entire input and perform the
// required authentication. This wrapper checks size, observed identity and
// metadata; it is not a filesystem snapshot or a hostile-path sandbox.
// Linux requires trusted procfs; Darwin retains a device-open race. The Windows
// candidate holds a read-sharing-only handle on local fixed NTFS. Native Windows
// qualification is mandatory; trusted path ancestors remain required.
func InspectStableFile[T any](ctx context.Context, path string, maxBytes int64, inspect func(io.Reader, int64) (T, error)) (T, error) {
	var zero T
	if ctx == nil || ctx.Err() != nil || maxBytes <= 0 || inspect == nil {
		return zero, ErrInspection
	}
	f, size, unchanged, err := openStableInspection(path, maxBytes)
	if err != nil {
		return zero, ErrInspection
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	r := bounded.Reader{Context: ctx, Source: f}
	limited := &io.LimitedReader{R: r, N: size}
	result, err := inspect(limited, size)
	if err != nil || limited.N != 0 || ctx.Err() != nil {
		return zero, ErrInspection
	}
	var tail [1]byte
	if n, e := r.Read(tail[:]); n != 0 || e != io.EOF {
		return zero, ErrInspection
	}
	if !unchanged() || ctx.Err() != nil {
		return zero, ErrInspection
	}
	closeErr := f.Close()
	f = nil
	if closeErr != nil || ctx.Err() != nil {
		return zero, ErrInspection
	}
	return result, nil
}

func sameInspectionFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && a.Mode().IsRegular() && b.Mode().IsRegular() && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && sameInspectionChangeStamp(a, b)
}
