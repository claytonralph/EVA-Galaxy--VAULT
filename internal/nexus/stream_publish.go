package nexus

import (
	"context"
	"io"
)

// labOutputWriter is a synchronous, provisional output ceiling. Any rejected
// write permanently invalidates the transaction, even if a callback ignores
// its error. The writer must not be retained or used concurrently.
type labOutputWriter struct {
	ctx            context.Context
	dst            io.Writer
	limit, written int64
	err            error
	closed         bool
}

func (w *labOutputWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errLabOutput
	}
	if w.err != nil {
		return 0, w.err
	}
	if w.ctx.Err() != nil || int64(len(p)) > w.limit-w.written {
		w.err = errLabOutput
		return 0, w.err
	}
	n, err := w.dst.Write(p)
	if n < 0 || n > len(p) {
		w.err = errLabOutput
		return 0, w.err
	}
	w.written += int64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = w.ctx.Err()
	}
	w.err = err
	return n, err
}
