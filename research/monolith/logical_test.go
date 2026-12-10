package monolith

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"testing"
)

type memoryStage struct {
	dirs, files                   []string
	data                          []byte
	aborted, failWrite, failAbort bool
}

func (s *memoryStage) Directory(p string) error           { s.dirs = append(s.dirs, p); return nil }
func (s *memoryStage) BeginFile(p string, n uint64) error { s.files = append(s.files, p); return nil }
func (s *memoryStage) Write(p []byte) (int, error) {
	if s.failWrite {
		return len(p) - 1, nil
	}
	s.data = append(s.data, p...)
	return len(p), nil
}
func (s *memoryStage) EndFile() error { return nil }

var abortFailure = errors.New("retained staging residue")

func (s *memoryStage) Abort() error {
	s.aborted = true
	s.data = nil
	s.dirs = nil
	s.files = nil
	if s.failAbort {
		return abortFailure
	}
	return nil
}
func entry(k byte, p string, n uint64) []byte {
	b := []byte{k, 0, 0}
	binary.BigEndian.PutUint16(b[1:], uint16(len(p)))
	b = append(b, p...)
	if k == KindFile {
		b = binary.BigEndian.AppendUint64(b, n)
	}
	return b
}
func data(k byte, p []byte, n uint32) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{KindData, k}, n), p...)
}
func endFile(p []byte) []byte { h := sha256.Sum256(p); return append([]byte{KindFileEnd}, h[:]...) }
func endArchive(entries, files, n uint64) []byte {
	b := []byte{KindArchiveEnd}
	for _, v := range []uint64{entries, files, n} {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	return b
}
func logicalFixture(t testing.TB, h [32]byte, records [][]byte) ([]byte, Limits, OpenFrame) {
	t.Helper()
	a := testAEAD(t)
	var b bytes.Buffer
	for i, p := range records {
		prefix := Prefix(uint64(i), uint32(len(p)+a.Overhead()))
		b.Write(prefix[:])
		b.Write(a.Seal(nil, nonce(uint64(i)), p, AAD(h, prefix)))
	}
	return b.Bytes(), Limits{uint64(len(records)), uint64(b.Len())}, func(i uint64, aad, ct []byte) ([]byte, error) { return a.Open(nil, nonce(i), ct, aad) }
}

var logicalHH = sha256.Sum256([]byte("public logical fixture header"))
var labLimits = LogicalLimits{20, 1 << 20, 2 << 20}

func runRecords(t testing.TB, records [][]byte, stage PrivateStage, lim LogicalLimits, decode DecodeChunk) (Summary, error) {
	b, l, o := logicalFixture(t, logicalHH, records)
	return ValidateContent(context.Background(), bytes.NewReader(b), logicalHH, l, lim, o, decode, stage)
}
func TestLogicalRoundTrip(t *testing.T) {
	p := []byte("synthetic data")
	s := &memoryStage{}
	r := [][]byte{entry(KindDirectory, "日本語", 0), entry(KindFile, "日本語/über.txt", uint64(len(p))), data(DataRaw, p[:3], 3), data(DataRaw, p[3:], uint32(len(p)-3)), endFile(p), entry(KindFile, "empty", 0), endFile(nil), endArchive(3, 2, uint64(len(p)))}
	sum, e := runRecords(t, r, s, labLimits, nil)
	if e != nil || sum != (Summary{3, 2, uint64(len(p))}) || !bytes.Equal(s.data, p) || s.aborted {
		t.Fatalf("%+v %v %+v", sum, e, s)
	}
}
func TestLogicalRejects(t *testing.T) {
	p := []byte("abc")
	f := entry(KindFile, "file", 3)
	d := data(DataRaw, p, 3)
	end := endFile(p)
	terminal := endArchive(1, 1, 3)
	tests := map[string][][]byte{
		"traversal":            {entry(KindFile, "../file", 0), endFile(nil), endArchive(1, 1, 0)},
		"absolute":             {entry(KindDirectory, "/root", 0), endArchive(1, 0, 0)},
		"windows device":       {entry(KindFile, "COM¹.txt", 0), endFile(nil), endArchive(1, 1, 0)},
		"alternate stream":     {entry(KindFile, "a:b", 0), endFile(nil), endArchive(1, 1, 0)},
		"normalisation":        {entry(KindDirectory, "e\u0301", 0), endArchive(1, 0, 0)},
		"case collision":       {entry(KindDirectory, "Straße", 0), entry(KindDirectory, "STRASSE", 0), endArchive(2, 0, 0)},
		"missing parent":       {entry(KindFile, "a/b", 0), endFile(nil), endArchive(1, 1, 0)},
		"parent case":          {entry(KindDirectory, "A", 0), entry(KindFile, "a/b", 0), endFile(nil), endArchive(2, 1, 0)},
		"file parent":          {entry(KindFile, "a", 0), endFile(nil), entry(KindFile, "a/b", 0), endFile(nil), endArchive(2, 2, 0)},
		"bad file digest":      {f, d, endFile([]byte("bad")), terminal},
		"short file":           {f, data(DataRaw, p[:2], 2), end, terminal},
		"long file":            {f, data(DataRaw, []byte("abcd"), 4), end, terminal},
		"wrong size":           {f, data(DataRaw, p, 2), end, terminal},
		"unknown codec":        {f, data(99, p, 3), end, terminal},
		"codec disabled":       {f, data(DataC1, p, 3), end, terminal},
		"unclosed file":        {f, d, terminal},
		"bad total":            {f, d, end, endArchive(1, 1, 2)},
		"bad file count":       {f, d, end, endArchive(1, 2, 3)},
		"bad entry count":      {f, d, end, endArchive(2, 1, 3)},
		"early terminal":       {endArchive(0, 0, 0), endArchive(0, 0, 0)},
		"no terminal":          {f, d, end},
		"orphan data":          {d, endArchive(0, 0, 0)},
		"zero data":            {f, data(DataRaw, nil, 0), d, end, terminal},
		"unknown kind":         {[]byte{99}, terminal},
		"oversize declaration": {entry(KindFile, "big", 1<<21), endFile(nil), endArchive(1, 1, 0)},
	}
	for name, r := range tests {
		t.Run(name, func(t *testing.T) {
			s := &memoryStage{}
			sum, e := runRecords(t, r, s, labLimits, nil)
			if e == nil || sum != (Summary{}) || !s.aborted || len(s.data) != 0 {
				t.Fatal("accepted or failed to abort", sum, e, s)
			}
		})
	}
}
func TestLogicalFailureLifecycle(t *testing.T) {
	p := []byte("abc")
	records := [][]byte{entry(KindFile, "file", 3), data(DataRaw, p, 3), endFile(p), endArchive(1, 1, 3)}
	b, l, o := logicalFixture(t, logicalHH, records)
	for _, name := range []string{"trailing", "tampered", "wrong header", "cancelled", "short write", "abort failure", "entry limit", "total limit"} {
		t.Run(name, func(t *testing.T) {
			s := &memoryStage{}
			raw := append([]byte{}, b...)
			h := logicalHH
			lim := labLimits
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "trailing":
				raw = append(raw, 1)
			case "tampered":
				raw[len(raw)-1] ^= 1
			case "wrong header":
				h[0] ^= 1
			case "cancelled":
				cancel()
			case "short write":
				s.failWrite = true
			case "abort failure":
				s.failWrite = true
				s.failAbort = true
			case "entry limit":
				lim.Entries = 0
			case "total limit":
				lim.TotalBytes = 2
				lim.FileBytes = 2
			}
			sum, e := ValidateContent(ctx, bytes.NewReader(raw), h, l, lim, o, nil, s)
			if e == nil || sum != (Summary{}) || !s.aborted {
				t.Fatal("unexpected result", sum, e)
			}
			if s.failAbort && !errors.Is(e, abortFailure) {
				t.Fatal("lost abort failure")
			}
		})
	}
}
func FuzzLogicalRecord(f *testing.F) {
	f.Add(entry(KindDirectory, "test", 0))
	f.Add([]byte{KindData, 0, 0, 0, 0, 1, 42})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, p []byte) {
		if len(p) > 4096 {
			return
		}
		m := machine{ctx: context.Background(), lim: labLimits, stage: &memoryStage{}, paths: make(map[string]pathEntry)}
		_, _ = m.record(p)
	})
}

// A lazy synthetic stream and digest-only private sink. No actual output file,
// no production key schedule; demonstrates bounded record working sets.
type logicalGenerator struct {
	a interface {
		Seal([]byte, []byte, []byte, []byte) []byte
	}
	h              [32]byte
	index, count   uint64
	pending, plain []byte
	digest         [32]byte
}

func (g *logicalGenerator) Read(b []byte) (int, error) {
	if len(g.pending) == 0 {
		var p []byte
		switch {
		case g.index == 0:
			p = entry(KindFile, "large.bin", g.count*uint64(len(g.plain)-6))
		case g.index <= g.count:
			p = g.plain
		case g.index == g.count+1:
			p = append([]byte{KindFileEnd}, g.digest[:]...)
		case g.index == g.count+2:
			p = endArchive(1, 1, g.count*uint64(len(g.plain)-6))
		default:
			return 0, io.EOF
		}
		prefix := Prefix(g.index, uint32(len(p)+TagSize))
		g.pending = append(g.pending[:0], prefix[:]...)
		g.pending = g.a.Seal(g.pending, nonce(g.index), p, AAD(g.h, prefix))
		g.index++
	}
	n := copy(b, g.pending)
	g.pending = g.pending[n:]
	return n, nil
}

type digestStage struct {
	h       hash.Hash
	n       uint64
	aborted bool
}

func (s *digestStage) Directory(string) error         { return ErrLogical }
func (s *digestStage) BeginFile(string, uint64) error { s.h = sha256.New(); return nil }
func (s *digestStage) Write(p []byte) (int, error)    { s.n += uint64(len(p)); return s.h.Write(p) }
func (s *digestStage) EndFile() error                 { return nil }
func (s *digestStage) Abort() error                   { s.aborted = true; return nil }
func TestLogicalStreamingGiB(t *testing.T) {
	if testing.Short() {
		t.Skip("large synthetic stream")
	}
	const count = 1033
	p := bytes.Repeat([]byte{0x42}, MaxLogicalChunk)
	plain := data(DataRaw, p, uint32(len(p)))
	h := sha256.New()
	for i := 0; i < count; i++ {
		h.Write(p)
	}
	var d [32]byte
	copy(d[:], h.Sum(nil))
	a := testAEAD(t)
	hh := sha256.Sum256([]byte("large logical synthetic fixture"))
	g := &logicalGenerator{a: a, h: hh, count: count, plain: plain, digest: d}
	n := uint64(count) * uint64(len(p))
	wire := uint64(len(entry(KindFile, "large.bin", n))+len(endFile(nil))+len(endArchive(1, 1, n))) + uint64(count)*uint64(len(plain)) + uint64(count+3)*(PrefixSize+TagSize)
	s := &digestStage{}
	sum, e := ValidateContent(context.Background(), g, hh, Limits{count + 3, wire}, LogicalLimits{1, n, n}, func(i uint64, aad, ct []byte) ([]byte, error) { return a.Open(nil, nonce(i), ct, aad) }, nil, s)
	if e != nil || sum.Bytes != n || s.n != n || !bytes.Equal(s.h.Sum(nil), d[:]) || s.aborted {
		t.Fatal(sum, e)
	}
	t.Logf("authenticated %d logical bytes, %d wire bytes", n, wire)
}
