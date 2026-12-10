package nexus

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
)

var errSourcePayload = errors.New("laboratory source payload rejected")

// readVerifiedLabFile reads exactly the expected bytes into caller-owned
// memory and checks the observed file identity and digest. The caller must
// hold a stable, trusted parent path. It does not provide a filesystem snapshot.
// A failed read clears the destination on a best-effort basis.
func readVerifiedLabFile(ctx context.Context, path string, expected os.FileInfo, digest [32]byte, dst []byte) (err error) {
	defer func() {
		if err != nil {
			clear(dst)
		}
	}()
	if ctx == nil || ctx.Err() != nil || expected == nil || !expected.Mode().IsRegular() || expected.Size() != int64(len(dst)) || len(dst) > 64<<20 {
		return errSourcePayload
	}
	before, err := os.Lstat(path)
	if err != nil || !matchesPayloadInfo(expected, before) {
		return errSourcePayload
	}
	f, err := os.Open(path)
	if err != nil {
		return errSourcePayload
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	opened, err := f.Stat()
	if err != nil || !matchesPayloadInfo(expected, opened) {
		return errSourcePayload
	}
	r := bounded.Reader{Context: ctx, Source: f}
	if _, err := io.ReadFull(r, dst); err != nil {
		return errSourcePayload
	}
	var extra [1]byte
	if n, err := r.Read(extra[:]); n != 0 || err != io.EOF {
		return errSourcePayload
	}
	after, err := f.Stat()
	if err != nil || !matchesPayloadInfo(expected, after) || sha256.Sum256(dst) != digest || ctx.Err() != nil {
		return errSourcePayload
	}
	current, err := os.Lstat(path)
	if err != nil || !matchesPayloadInfo(expected, current) || ctx.Err() != nil {
		return errSourcePayload
	}
	return nil
}

func matchesPayloadInfo(a, b os.FileInfo) bool {
	return a != nil && b != nil && b.Mode().IsRegular() && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
