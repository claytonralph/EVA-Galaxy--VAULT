package nexus

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

const MaxLabOutputBytes int64 = 128 << 20

var errLabOutput = errors.New("laboratory output rejected")

// LabOutputResult separates exclusive publication from cleanup failure.
type LabOutputResult struct {
	Published bool
	Bytes     int64
	Residue   string
}

// PublishLabVerifiedOutput stages caller-supplied ciphertext only and invokes
// the caller's trusted complete verifier on the actual staged bytes. The parent
// and ancestors must be private, stable and exclusively controlled, including
// inherited Windows ACLs. This is not a cryptographic verifier, a hostile-path
// sandbox, a crash-durable transaction, or a credential-authorised archive API.
// The reservation accounts for the declared output ceiling, not actual memory
// or disk quotas. Hard links must be supported; no replacement fallback exists.
func PublishLabVerifiedOutput(ctx context.Context, pool *resource.Admission, destination string, source io.Reader, maxBytes int64, verify func(context.Context, io.Reader) error) (result LabOutputResult, err error) {
	if ctx == nil || ctx.Err() != nil || source == nil || verify == nil || !filepath.IsAbs(destination) || filepath.Clean(destination) != destination || maxBytes <= 0 || maxBytes > MaxLabOutputBytes {
		return result, errLabOutput
	}
	release, err := pool.TryReserve(ctx, uint64(maxBytes))
	if err != nil {
		return result, err
	}
	defer release()
	return publishLabVerifiedOutput(ctx, destination, source, maxBytes, verify)
}

// The caller must hold a reservation covering this entire operation.
func publishLabVerifiedOutput(ctx context.Context, destination string, source io.Reader, maxBytes int64, verify func(context.Context, io.Reader) error) (result LabOutputResult, err error) {
	if source == nil {
		return result, errLabOutput
	}
	return publishLabProducedOutput(ctx, destination, maxBytes, func(w io.Writer) error {
		r := bounded.Reader{Context: ctx, Source: source}
		if _, err := io.Copy(w, io.LimitReader(r, maxBytes)); err != nil {
			return err
		}
		var extra [1]byte
		if count, end := r.Read(extra[:]); count != 0 || end != io.EOF {
			return errLabOutput
		}
		return nil
	}, verify)
}

// The trusted synchronous producer writes provisional output only. No output
// is published until production and the existing complete verifier succeed.
func publishLabProducedOutput(ctx context.Context, destination string, maxBytes int64, produce func(io.Writer) error, verify func(context.Context, io.Reader) error) (result LabOutputResult, err error) {
	if ctx == nil || ctx.Err() != nil || produce == nil || verify == nil || !filepath.IsAbs(destination) || filepath.Clean(destination) != destination || maxBytes <= 0 || maxBytes > MaxLabOutputBytes {
		return result, errLabOutput
	}
	parent := filepath.Dir(destination)
	if parent == destination {
		return result, errLabOutput
	}
	parentInfo, err := captureLabParentInfo(parent)
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		return result, errLabOutput
	}
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		return result, errLabOutput
	}
	stage, err := os.CreateTemp(parent, ".eva-output-*")
	if err != nil {
		return result, err
	}
	name := stage.Name()
	defer func() {
		if stage != nil {
			err = errors.Join(err, stage.Close())
		}
		if current, e := captureLabParentInfo(parent); e != nil || !os.SameFile(parentInfo, current) {
			result.Residue = name
			err = errors.Join(err, errLabOutput)
			return
		}
		if e := os.Remove(name); e != nil {
			result.Residue = name
			err = errors.Join(err, e)
		}
	}()
	w := &labOutputWriter{ctx: ctx, dst: stage, limit: maxBytes}
	defer func() { w.closed = true }()
	productionErr := produce(w)
	w.closed = true
	n := w.written
	if productionErr != nil || w.err != nil || n <= 0 || ctx.Err() != nil {
		return result, errors.Join(errLabOutput, productionErr, w.err)
	}
	if err := stage.Sync(); err != nil {
		return result, err
	}
	original, err := stage.Stat()
	if err != nil || original.Size() != n || !original.Mode().IsRegular() {
		return result, errLabOutput
	}
	if err := stage.Close(); err != nil {
		stage = nil
		return result, err
	}
	stage = nil
	reader, err := os.Open(name)
	if err != nil {
		return result, err
	}
	defer func() {
		if reader != nil {
			_ = reader.Close()
		}
	}()
	checked, err := reader.Stat()
	if err != nil || !os.SameFile(original, checked) || checked.Size() != n {
		return result, errLabOutput
	}
	limited := &io.LimitedReader{R: bounded.Reader{Context: ctx, Source: reader}, N: n}
	verification := verify(ctx, limited)
	var tail [1]byte
	count, end := reader.Read(tail[:])
	closeErr := reader.Close()
	reader = nil
	if verification != nil || limited.N != 0 || count != 0 || end != io.EOF || closeErr != nil || ctx.Err() != nil {
		return result, errors.Join(errLabOutput, verification, closeErr)
	}
	current, err := os.Lstat(name)
	if err != nil || !os.SameFile(original, current) || current.Size() != n || !current.ModTime().Equal(original.ModTime()) {
		return result, errLabOutput
	}
	p, err := captureLabParentInfo(parent)
	if err != nil || !os.SameFile(parentInfo, p) || !p.IsDir() || ctx.Err() != nil {
		return result, errLabOutput
	}
	// The hard link is the exclusive commit point. Do not roll back a successful
	// publication if cancellation or staging cleanup follows it.
	if err := os.Link(name, destination); err != nil {
		return result, err
	}
	result.Published, result.Bytes = true, n
	return result, nil
}
