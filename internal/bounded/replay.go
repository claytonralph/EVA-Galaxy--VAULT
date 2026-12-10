package bounded

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
)

var ErrReplay = errors.New("provisional stream replay rejected")

// CopyExactDigest copies exactly size bytes and checks EOF and SHA-256. The
// destination is provisional and must be discarded on ANY error. The digest
// is not authentication; the caller owns independent authentication and all
// storage bounds. The source and destination must not alias.
func CopyExactDigest(ctx context.Context, source io.Reader, destination io.Writer, size int64, expected [32]byte) error {
	if ctx == nil || ctx.Err() != nil || source == nil || destination == nil || size < 0 {
		return ErrReplay
	}
	r := Reader{Context: ctx, Source: source}
	w := &Writer{Context: ctx, Destination: destination}
	h := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(w, h), io.LimitReader(r, size), make([]byte, 32<<10))
	if err != nil || n != size {
		return ErrReplay
	}
	var tail [1]byte
	if n, err := r.Read(tail[:]); n != 0 || err != io.EOF || ctx.Err() != nil {
		return ErrReplay
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	if digest != expected {
		return ErrReplay
	}
	return nil
}
