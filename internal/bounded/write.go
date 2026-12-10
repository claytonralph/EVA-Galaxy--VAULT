package bounded

import (
	"context"
	"io"
)

// Writer rejects incomplete writes and cancellation. The first failure is
// sticky. The destination is provisional; success does not imply publication.
// This synchronous wrapper is not safe for concurrent use.
type Writer struct {
	Context     context.Context
	Destination io.Writer
	failure     error
}

func (w *Writer) Write(p []byte) (int, error) {
	if w.failure != nil {
		return 0, w.failure
	}
	if w.Context == nil || w.Destination == nil {
		w.failure = io.ErrClosedPipe
		return 0, w.failure
	}
	if err := w.Context.Err(); err != nil {
		w.failure = err
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := w.Destination.Write(p)
	if n < 0 || n > len(p) {
		n, err = 0, io.ErrShortWrite
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = w.Context.Err()
	}
	w.failure = err
	return n, err
}
