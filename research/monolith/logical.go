package monolith

// Experimental logical records. No production format ID, key schedule or
// filesystem publication is defined. The caller must independently verify the
// signed header and sender, and use an exclusively owned private stage.
import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

const (
	KindDirectory   byte = 1
	KindFile        byte = 2
	KindData        byte = 3
	KindFileEnd     byte = 4
	KindArchiveEnd  byte = 5
	DataRaw         byte = 0
	DataC1          byte = 1 // isolated codec adapter only
	MaxLogicalChunk      = 1<<20 - 8192
	MaxPathBytes         = 1024
	MaxEntriesLab        = 16384
)

var ErrLogical = errors.New("monolith lab: invalid logical record or staging failure")

type LogicalLimits struct{ Entries, FileBytes, TotalBytes uint64 }
type Summary struct{ Entries, Files, Bytes uint64 }

// PrivateStage never publishes data, never follows links, and owns all staging.
// Abort must discard or retain/account for residue; no unidentified deletion.
// Data is borrowed until Write returns. Abort may fail, and its error is returned.
type PrivateStage interface {
	Directory(path string) error
	BeginFile(path string, size uint64) error
	Write(p []byte) (int, error)
	EndFile() error
	Abort() error
}

// OpenFrame authenticates the ciphertext before returning privately owned plaintext.
// DecodeChunk must enforce the admitted size before allocation and return privately
// owned bytes. No production codec is selected. Neither callback may publish.
type OpenFrame func(index uint64, aad, ciphertext []byte) ([]byte, error)
type DecodeChunk func(ctx context.Context, encoded []byte, logical uint32) ([]byte, error)

// ValidateContent stages authenticated records, with no publication API. A nil
// result means only this lab grammar and frame validation passed. Outer signature,
// credential policy and safe transaction commit remain separate prerequisites.
func ValidateContent(ctx context.Context, r io.Reader, hh [32]byte, wire Limits, lim LogicalLimits, open OpenFrame, decode DecodeChunk, stage PrivateStage) (summary Summary, err error) {
	if stage == nil {
		return Summary{}, ErrLogical
	}
	ok := false
	defer func() {
		if !ok {
			summary = Summary{}
			err = errors.Join(err, stage.Abort())
		}
	}()
	if ctx == nil || ctx.Err() != nil || open == nil || lim.Entries == 0 || lim.Entries > MaxEntriesLab || lim.FileBytes > lim.TotalBytes {
		return Summary{}, ErrLogical
	}
	m := machine{ctx: ctx, lim: lim, stage: stage, decode: decode, paths: make(map[string]pathEntry)}
	err = Validate(r, hh, wire, func(i uint64, aad, ct []byte) (bool, error) {
		if ctx.Err() != nil {
			return false, ErrLogical
		}
		p, e := open(i, aad, ct)
		if e != nil {
			clear(p)
			return false, ErrLogical
		}
		defer clear(p)
		if len(p) == 0 || len(p) > MaxCiphertext-TagSize {
			return false, ErrLogical
		}
		return m.record(p)
	})
	if err != nil || ctx.Err() != nil {
		return Summary{}, ErrLogical
	}
	ok = true
	return m.summary, nil
}

type pathEntry struct {
	exact     string
	directory bool
}
type machine struct {
	ctx       context.Context
	lim       LogicalLimits
	stage     PrivateStage
	decode    DecodeChunk
	paths     map[string]pathEntry
	summary   Summary
	current   hash.Hash
	remaining uint64
}

func fold(s string) string { return norm.NFC.String(cases.Fold().String(s)) }
func validPath(p string) bool {
	if p == "" || len(p) > MaxPathBytes || !utf8.ValidString(p) || !norm.NFC.IsNormalString(p) {
		return false
	}
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." || c == ".." || len(c) > 255 || strings.TrimSpace(c) != c || strings.HasSuffix(c, ".") {
			return false
		}
		for _, r := range c {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || strings.ContainsRune(`\:*?"<>|`, r) {
				return false
			}
		}
		base := strings.TrimRight(strings.SplitN(fold(c), ".", 2)[0], " ")
		switch base {
		case "con", "prn", "aux", "nul", "conin$", "conout$":
			return false
		}
		if strings.HasPrefix(base, "com") || strings.HasPrefix(base, "lpt") {
			suffix := base[3:]
			if len([]rune(suffix)) == 1 && strings.Contains("0123456789¹²³", suffix) {
				return false
			}
		}
	}
	return true
}
func (m *machine) add(path string, dir bool) error {
	if !validPath(path) || m.summary.Entries >= m.lim.Entries {
		return ErrLogical
	}
	key := fold(path)
	if _, exists := m.paths[key]; exists {
		return ErrLogical
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		parent := path[:i]
		e, exists := m.paths[fold(parent)]
		if !exists || !e.directory || e.exact != parent {
			return ErrLogical
		}
	}
	m.paths[key] = pathEntry{path, dir}
	m.summary.Entries++
	return nil
}
func (m *machine) record(p []byte) (bool, error) {
	bad := func() (bool, error) { return false, ErrLogical }
	if m.ctx.Err() != nil || len(p) == 0 {
		return bad()
	}
	switch p[0] {
	case KindDirectory, KindFile:
		if m.current != nil || len(p) < 3 {
			return bad()
		}
		n := int(binary.BigEndian.Uint16(p[1:3]))
		extra := 0
		if p[0] == KindFile {
			extra = 8
		}
		if n == 0 || n > MaxPathBytes || len(p) != 3+n+extra {
			return bad()
		}
		path := string(p[3 : 3+n])
		if m.add(path, p[0] == KindDirectory) != nil {
			return bad()
		}
		if p[0] == KindDirectory {
			if m.stage.Directory(path) != nil {
				return bad()
			}
			return false, nil
		}
		size := binary.BigEndian.Uint64(p[3+n:])
		if size > m.lim.FileBytes || size > m.lim.TotalBytes-m.summary.Bytes {
			return bad()
		}
		if m.stage.BeginFile(path, size) != nil {
			return bad()
		}
		m.current = sha256.New()
		m.remaining = size
		m.summary.Files++
		return false, nil
	case KindData:
		if m.current == nil || len(p) < 6 {
			return bad()
		}
		n := binary.BigEndian.Uint32(p[2:6])
		if n == 0 || n > MaxLogicalChunk || uint64(n) > m.remaining {
			return bad()
		}
		b := p[6:]
		switch p[1] {
		case DataRaw:
			if len(b) != int(n) {
				return bad()
			}
		case DataC1:
			if m.decode == nil {
				return bad()
			}
			var e error
			b, e = m.decode(m.ctx, b, n)
			if e != nil || len(b) != int(n) {
				clear(b)
				return bad()
			}
			defer clear(b)
		default:
			return bad()
		}
		if m.ctx.Err() != nil {
			return bad()
		}
		w, e := m.stage.Write(b)
		if e != nil || w != len(b) {
			return bad()
		}
		m.current.Write(b)
		m.remaining -= uint64(n)
		m.summary.Bytes += uint64(n)
		return false, nil
	case KindFileEnd:
		if m.current == nil || m.remaining != 0 || len(p) != 33 {
			return bad()
		}
		if string(m.current.Sum(nil)) != string(p[1:]) || m.stage.EndFile() != nil {
			return bad()
		}
		m.current = nil
		return false, nil
	case KindArchiveEnd:
		if m.current != nil || len(p) != 25 || binary.BigEndian.Uint64(p[1:9]) != m.summary.Entries || binary.BigEndian.Uint64(p[9:17]) != m.summary.Files || binary.BigEndian.Uint64(p[17:25]) != m.summary.Bytes {
			return bad()
		}
		return true, nil
	default:
		return bad()
	}
}
