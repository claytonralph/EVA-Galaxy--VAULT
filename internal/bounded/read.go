// Package bounded provides fail-closed read helpers for untrusted metadata.
package bounded

import (
	"context"
	"io"
)

// Reader checks cancellation between reads and rejects repeated lack of progress.
// A blocked underlying Read still needs a caller-provided deadline or cancellation.
type Reader struct {
	Context context.Context
	Source  io.Reader
}

func (r Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.Context == nil || r.Source == nil {
		return 0, io.ErrUnexpectedEOF
	}
	for i := 0; i < 16; i++ {
		if err := r.Context.Err(); err != nil {
			return 0, err
		}
		n, err := r.Source.Read(p)
		if n < 0 || n > len(p) {
			return 0, io.ErrUnexpectedEOF
		}
		if cancelErr := r.Context.Err(); cancelErr != nil {
			return 0, cancelErr
		}
		if err != nil && err != io.EOF {
			return 0, err
		}
		if n != 0 || err != nil {
			return n, err
		}
	}
	return 0, io.ErrNoProgress
}
