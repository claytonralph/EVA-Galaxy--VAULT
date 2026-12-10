package monolith

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

// RecordWriter sends privately owned logical records to a trusted synchronous
// experimental sealing sink. The sink must consume before returning and keep
// any partial output private. Abort must discard/account for private residue.
// This writer does not allocate keys, a format ID, or a signed header. Exact
// wire-count commitment and outer signature remain open design obligations.
type RecordSink interface {
	Record([]byte) error
	Abort() error
}

type SourceEntry struct {
	Path      string
	Directory bool
	Size      uint64
	Reader    io.Reader
}

// WriteRawContent emits a canonical raw logical record stream. Each source
// must be an immutable, privately owned snapshot, not an arbitrary live file.
// Input metadata is bounded by the lab limits; the writer retains only one
// data chunk. Compression belongs to a separately reviewed writer profile.
func WriteRawContent(ctx context.Context, entries []SourceEntry, lim LogicalLimits, sink RecordSink) (summary Summary, err error) {
	if sink == nil {
		return Summary{}, ErrLogical
	}
	ok := false
	defer func() {
		if !ok {
			summary = Summary{}
			err = errors.Join(err, sink.Abort())
		}
	}()
	if ctx == nil || ctx.Err() != nil || lim.Entries == 0 || lim.Entries > MaxEntriesLab || lim.FileBytes > lim.TotalBytes || uint64(len(entries)) > lim.Entries {
		return Summary{}, ErrLogical
	}
	m := machine{lim: lim, paths: make(map[string]pathEntry)}
	// Pre-admit every name, directory and declared size before invoking the sink.
	for _, e := range entries {
		if ctx.Err() != nil || m.add(e.Path, e.Directory) != nil {
			return Summary{}, ErrLogical
		}
		if e.Directory {
			if e.Size != 0 || e.Reader != nil {
				return Summary{}, ErrLogical
			}
			continue
		}
		if e.Reader == nil || e.Size > lim.FileBytes || e.Size > lim.TotalBytes-m.summary.Bytes {
			return Summary{}, ErrLogical
		}
		m.summary.Files++
		m.summary.Bytes += e.Size
	}
	emit := func(p []byte) error {
		defer clear(p)
		if ctx.Err() != nil || sink.Record(p) != nil {
			return ErrLogical
		}
		return nil
	}
	chunk := make([]byte, 6+MaxLogicalChunk)
	defer clear(chunk)
	for _, e := range entries {
		k := KindFile
		if e.Directory {
			k = KindDirectory
		}
		p := []byte{k, 0, 0}
		binary.BigEndian.PutUint16(p[1:3], uint16(len(e.Path)))
		p = append(p, e.Path...)
		if !e.Directory {
			p = binary.BigEndian.AppendUint64(p, e.Size)
		}
		if emit(p) != nil {
			return Summary{}, ErrLogical
		}
		if e.Directory {
			continue
		}
		h := sha256.New()
		remaining := e.Size
		for remaining > 0 {
			if ctx.Err() != nil {
				return Summary{}, ErrLogical
			}
			n := uint64(MaxLogicalChunk)
			if remaining < n {
				n = remaining
			}
			p := chunk[:6+int(n)]
			p[0], p[1] = KindData, DataRaw
			binary.BigEndian.PutUint32(p[2:6], uint32(n))
			if readFull(e.Reader, p[6:]) != nil {
				return Summary{}, ErrLogical
			}
			h.Write(p[6:])
			if emit(p) != nil {
				return Summary{}, ErrLogical
			}
			remaining -= n
		}
		var extra [1]byte
		n, e2 := e.Reader.Read(extra[:])
		if n != 0 || e2 != io.EOF {
			return Summary{}, ErrLogical
		}
		if emit(append([]byte{KindFileEnd}, h.Sum(nil)...)) != nil {
			return Summary{}, ErrLogical
		}
	}
	p := []byte{KindArchiveEnd}
	for _, n := range []uint64{m.summary.Entries, m.summary.Files, m.summary.Bytes} {
		p = binary.BigEndian.AppendUint64(p, n)
	}
	if emit(p) != nil || ctx.Err() != nil {
		return Summary{}, ErrLogical
	}
	ok = true
	return m.summary, nil
}
