package aegis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// BuildLabTranscript is the existing bounded in-memory compatibility API.
// It returns no partial transcript. The caller must supply a fresh independent
// 32-byte data key per build and immutable manifest entries.
func BuildLabTranscript(ctx context.Context, source io.Reader, key []byte, entries []nexus.ContentEntry, budget nexus.RestoreBudget) ([]byte, error) {
	var wire bytes.Buffer
	if _, err := WriteLabTranscript(ctx, source, &wire, key, entries, budget); err != nil {
		return nil, err
	}
	return wire.Bytes(), nil
}

// WriteLabTranscript emits the existing laboratory record format to a trusted
// synchronous provisional ciphertext sink. It retains at most one plaintext
// record and its ciphertext, plus bounded manifest state, not the whole wire.
// The caller must discard all output on error, use a fresh independent 32-byte
// data key per invocation, and separately verify the complete staged transcript
// before publication. No credential scheme, new format or file API is provided.
// Returned evidence describes emission, not independent verification.
func WriteLabTranscript(ctx context.Context, source io.Reader, destination io.Writer, key []byte, entries []nexus.ContentEntry, budget nexus.RestoreBudget) (TranscriptEvidence, error) {
	var zero TranscriptEvidence
	if ctx == nil || ctx.Err() != nil || source == nil || destination == nil || len(key) != 32 || len(entries) > nexus.MaxLabStageEntries {
		return zero, errRecord
	}
	budget.TotalBytes = min(budget.TotalBytes, labMaxBytes)
	budget.FileBytes = min(budget.FileBytes, labMaxBytes)
	check, err := nexus.NewLabContentCheck(ctx, entries, budget)
	if err != nil {
		return zero, errRecord
	}
	var total uint64
	for _, entry := range entries {
		total += entry.Bytes
	}
	r := bounded.Reader{Context: ctx, Source: source}
	wireHash := sha256.New()
	w := &bounded.Writer{Context: ctx, Destination: io.MultiWriter(destination, wireHash)}
	if _, err := w.Write(labHeader); err != nil {
		return zero, errRecord
	}
	buf := make([]byte, maxRecordBytes)
	defer clear(buf)
	h := sha256.New()
	var count uint32
	appendRecord := func(kind byte, plain []byte) error {
		sealed, err := sealRecord(key, plain, labContext(kind, count))
		if err != nil {
			return errRecord
		}
		var prefix [5]byte
		prefix[0] = kind
		binary.BigEndian.PutUint32(prefix[1:], uint32(len(sealed)))
		if _, err = w.Write(prefix[:]); err != nil {
			return errRecord
		}
		if _, err = w.Write(sealed); err != nil {
			return errRecord
		}
		return nil
	}
	for remaining := total; remaining != 0; {
		n := int(min(uint64(len(buf)), remaining))
		if ctx.Err() != nil || count >= labMaxRecords {
			return zero, errRecord
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil || check.Consume(buf[:n]) != nil {
			return zero, errRecord
		}
		h.Write(buf[:n])
		if err := appendRecord(1, buf[:n]); err != nil {
			return zero, errRecord
		}
		count++
		remaining -= uint64(n)
	}
	var tail [1]byte
	if n, err := r.Read(tail[:]); n != 0 || err != io.EOF || check.Finish() != nil || ctx.Err() != nil {
		return zero, errRecord
	}
	terminal := binary.BigEndian.AppendUint32(nil, count)
	terminal = binary.BigEndian.AppendUint64(terminal, total)
	terminal = append(terminal, h.Sum(nil)...)
	defer clear(terminal)
	if err := appendRecord(2, terminal); err != nil || ctx.Err() != nil {
		return zero, errRecord
	}
	var result TranscriptEvidence
	copy(result.CiphertextSHA256[:], wireHash.Sum(nil))
	result.Records = count
	result.PlaintextBytes = total
	return result, nil
}
