package monolith

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

type captureRecords struct {
	r           [][]byte
	abort, fail bool
}

func (s *captureRecords) Record(p []byte) error {
	if s.fail {
		return ErrLogical
	}
	s.r = append(s.r, append([]byte{}, p...))
	return nil
}
func (s *captureRecords) Abort() error { s.abort = true; s.r = nil; return nil }
func TestWriterToLogicalRoundTrip(t *testing.T) {
	p := bytes.Repeat([]byte("logical writer fixture"), 60000)
	src := []SourceEntry{{Path: "資料", Directory: true}, {Path: "資料/Über.txt", Size: uint64(len(p)), Reader: bytes.NewReader(p)}, {Path: "empty", Reader: bytes.NewReader(nil)}}
	lim := LogicalLimits{10, 2 << 20, 3 << 20}
	sink := &captureRecords{}
	summary, e := WriteRawContent(context.Background(), src, lim, sink)
	if e != nil || summary != (Summary{3, 2, uint64(len(p))}) || sink.abort {
		t.Fatal(summary, e)
	}
	s := &memoryStage{}
	other, e := runRecords(t, sink.r, s, lim, nil)
	if e != nil || other != summary || !bytes.Equal(s.data, p) {
		t.Fatal(other, e)
	}
	if len(sink.r) != 8 {
		t.Fatal("wrong record count", len(sink.r))
	}
}
func TestWriterFailure(t *testing.T) {
	for _, name := range []string{"short", "long", "stalled", "bad path", "bad parent", "quota", "sink", "cancel", "dir data", "nil source"} {
		t.Run(name, func(t *testing.T) {
			s := &captureRecords{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			src := []SourceEntry{{Path: "a", Size: 3, Reader: bytes.NewReader([]byte("abc"))}}
			lim := labLimits
			switch name {
			case "short":
				src[0].Size = 4
			case "long":
				src[0].Size = 2
			case "stalled":
				src[0].Reader = noProgress{}
			case "bad path":
				src[0].Path = "../a"
			case "bad parent":
				src[0].Path = "a/b"
			case "quota":
				lim.FileBytes = 2
			case "sink":
				s.fail = true
			case "cancel":
				cancel()
			case "dir data":
				src[0].Directory = true
			case "nil source":
				src[0].Reader = nil
			}
			summary, e := WriteRawContent(ctx, src, lim, s)
			if e == nil || !s.abort || len(s.r) != 0 || summary != (Summary{}) {
				t.Fatal(summary, e, s)
			}
		})
	}
}

type errorSource struct{}

func (errorSource) Read([]byte) (int, error) { return 0, errors.New("read failed") }

var _ io.Reader = errorSource{}

func TestWriterReadFailure(t *testing.T) {
	s := &captureRecords{}
	_, e := WriteRawContent(context.Background(), []SourceEntry{{Path: "bad", Size: 1, Reader: errorSource{}}}, labLimits, s)
	if e == nil || !s.abort {
		t.Fatal(e)
	}
}
