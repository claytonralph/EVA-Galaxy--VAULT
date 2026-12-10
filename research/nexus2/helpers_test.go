//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// ---- synthetic sources ------------------------------------------------------

type memSource struct {
	dirs  []string
	files map[string][]byte
	// mutate, if set, alters content on the given open count (1 = plan, 2 = write).
	mutate func(path string, open int, b []byte) []byte
	opens  map[string]int
}

func (m *memSource) Entries() ([]SourceEntry, error) {
	var out []SourceEntry
	for _, d := range m.dirs {
		out = append(out, SourceEntry{Path: d, Dir: true})
	}
	for p, b := range m.files {
		out = append(out, SourceEntry{Path: p, Size: uint64(len(b))})
	}
	return out, nil
}

func (m *memSource) Open(p string) (io.ReadCloser, error) {
	b, ok := m.files[p]
	if !ok {
		return nil, errors.New("missing")
	}
	if m.opens == nil {
		m.opens = map[string]int{}
	}
	m.opens[p]++
	if m.mutate != nil {
		b = m.mutate(p, m.opens[p], bytes.Clone(b))
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	x := uint32(seed)*2654435761 + 1
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x)
	}
	return b
}

// smallSource is a three-file tree used as the base of negative vectors.
func smallSource() *memSource {
	return &memSource{dirs: []string{"d"}, files: map[string][]byte{
		"d/a.bin": pattern(150000, 9), "e.txt": []byte("hello"), "f.txt": []byte("NEXUS II negative vector base\n")}}
}

func fixtureSource() *memSource {
	return &memSource{
		dirs: []string{"docs", "docs/über", "empty-dir"},
		files: map[string][]byte{
			"readme.txt":             []byte("NEXUS II / MONOLITH public synthetic fixture\n"),
			"docs/über/naïve.txt":    []byte(strings.Repeat("compressible text line\n", 4000)),
			"docs/big.bin":           pattern(BlockLogical+12345, 7), // two blocks
			"docs/empty.txt":         {},
			"日本語.dat":                pattern(70000, 3),
		},
	}
}

// ---- credential fixtures -----------------------------------------------------

var testSeed = bytes.Repeat([]byte{0x5a}, 32)

func signer(t testing.TB) *Signer {
	s, err := NewSigner(testSeed)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func limiter(t testing.TB) *credential.Limiter {
	l, err := credential.NewLimiter(4, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func policy(m credential.Mode) credential.Policy {
	return credential.Policy{ExpectedMode: m, MaxSlots: credential.MaxSlots, MaxMemoryKiB: 262144, MaxWorkKiBPasses: credential.MaxOperationWorkKiBPasses}
}

func pw(t testing.TB, s string) []byte {
	b, err := credential.PreparePassword([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var a64 = credential.ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}

type modeFixture struct {
	mode         credential.Mode
	create, open credential.Factors
	wrong        credential.Factors
}

func modeFixtures(t testing.TB) []modeFixture {
	r, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := hpke.MLKEM768X25519().GenerateKey()
	return []modeFixture{
		{credential.Personal, credential.Factors{Password: pw(t, "public nx2 personal")}, credential.Factors{Password: pw(t, "public nx2 personal")}, credential.Factors{Password: pw(t, "public nx2 Personal")}},
		{credential.Quantum, credential.Factors{Recipient: r.PublicKey()}, credential.Factors{Private: r}, credential.Factors{Private: other}},
		{credential.Fortress, credential.Factors{Password: pw(t, "public nx2 fortress"), Recipient: r.PublicKey()}, credential.Factors{Password: pw(t, "public nx2 fortress"), Private: r}, credential.Factors{Password: pw(t, "public nx2 fortress"), Private: other}},
	}
}

func sealParams(t testing.TB, f modeFixture) SealParams {
	return SealParams{Limiter: limiter(t), Mode: f.mode, Factors: []credential.Factors{f.create}, Policy: policy(f.mode), Argon: a64, Revision: 1}
}

// build seals src and returns the archive bytes.
func build(t testing.TB, f modeFixture, src Source, opt Options) ([]byte, *Plan, Result) {
	t.Helper()
	plan, err := PlanArchive(context.Background(), src, opt)
	if err != nil {
		t.Fatal("plan:", err)
	}
	var buf bytes.Buffer
	res, err := Write(context.Background(), &buf, plan, sealParams(t, f), signer(t))
	if err != nil {
		t.Fatal("write:", err)
	}
	if uint64(buf.Len()) != res.Bytes {
		t.Fatalf("size %d != planned %d", buf.Len(), res.Bytes)
	}
	return buf.Bytes(), plan, res
}

// ---- memory stage ------------------------------------------------------------

type memStage struct {
	files   map[string][]byte
	dirs    []string
	cur     string
	aborted bool
	onWrite func()
}

func newMemStage() *memStage { return &memStage{files: map[string][]byte{}} }

func (s *memStage) Directory(p string) error { s.dirs = append(s.dirs, p); return nil }
func (s *memStage) BeginFile(p string, _ uint64) error {
	s.cur = p
	s.files[p] = []byte{}
	return nil
}
func (s *memStage) Write(p []byte) error {
	if s.onWrite != nil {
		s.onWrite()
	}
	s.files[s.cur] = append(s.files[s.cur], p...)
	return nil
}
func (s *memStage) EndFile() error { s.cur = ""; return nil }
func (s *memStage) Abort() error   { s.aborted = true; s.files = nil; return nil }

func admitTo(s Stage) func(*Catalogue) (Stage, error) {
	return func(*Catalogue) (Stage, error) { return s, nil }
}

func extractBytes(t testing.TB, ctx context.Context, archive []byte, f credential.Factors, mode credential.Mode, codec Codec, st *memStage) (Summary, error) {
	t.Helper()
	ins, err := Inspect(ctx, bytes.NewReader(archive), uint64(len(archive)), signer(t).Public())
	if err != nil {
		return Summary{}, err
	}
	keys, err := OpenKeys(limiter(t), ins, f, policy(mode))
	if err != nil {
		return Summary{}, err
	}
	defer keys.Clear()
	return Extract(ctx, bytes.NewReader(archive), ins, keys, codec, admitTo(st))
}

func sameContent(t testing.TB, src *memSource, st *memStage) {
	t.Helper()
	if len(st.files) != len(src.files) {
		t.Fatalf("file count %d != %d", len(st.files), len(src.files))
	}
	for p, b := range src.files {
		if !bytes.Equal(st.files[p], b) {
			t.Fatalf("content mismatch for %q", p)
		}
	}
	got := append([]string(nil), st.dirs...)
	want := append([]string(nil), src.dirs...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("dirs %v != %v", got, want)
	}
}

// ---- forger ------------------------------------------------------------------
//
// A forger holds an archive's real content keys and the real signing key: it
// models a malicious or buggy sender. It can produce archives that are
// cryptographically valid and signed but violate exactly one content rule, so
// each reader check is shown to be independently necessary.

type forger struct {
	core []byte
	h    *credential.Header
	hh   [32]byte
	keys Keys
	sk   *Signer
}

func newForger(t testing.TB, archive []byte, f modeFixture) *forger {
	t.Helper()
	ins, err := Inspect(context.Background(), bytes.NewReader(archive), uint64(len(archive)), signer(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := OpenKeys(limiter(t), ins, f.open, policy(f.mode))
	if err != nil {
		t.Fatal(err)
	}
	return &forger{core: ins.Core, h: ins.Header, hh: ins.HH, keys: keys, sk: signer(t)}
}

// seal encrypts a full plaintext stream (N*ChunkBytes) with m metadata chunks
// under the archive's real HH and keys, and signs it.
func (fg *forger) seal(t testing.TB, plain []byte, m uint32) []byte {
	t.Helper()
	n := fg.h.ChunkCount
	if len(plain) != int(n)*ChunkBytes {
		t.Fatalf("forger plaintext %d != %d", len(plain), int(n)*ChunkBytes)
	}
	cc := newChunkCipher(fg.keys, fg.hh, n)
	cc.m = m
	var out bytes.Buffer
	out.WriteString(Magic)
	binary.Write(&out, binary.BigEndian, uint32(len(fg.core)))
	out.Write(fg.core)
	d := sha256.New()
	d.Write([]byte(streamLabel))
	for i := uint64(0); i < uint64(n); i++ {
		ct, err := cc.seal(nil, i, plain[i*ChunkBytes:(i+1)*ChunkBytes])
		if err != nil {
			t.Fatal(err)
		}
		d.Write(ct)
		out.Write(ct)
	}
	var sd [32]byte
	d.Sum(sd[:0])
	sig, err := fg.sk.sk.SignDeterministic(Statement(fg.core, n, sd), &mldsa.Options{Context: SignContext})
	if err != nil {
		t.Fatal(err)
	}
	out.Write(fg.sk.Public())
	out.Write(sig)
	return out.Bytes()
}

// plaintext decrypts an archive back to its full plaintext stream.
func (fg *forger) plaintext(t testing.TB, archive []byte, m uint32) []byte {
	t.Helper()
	n := fg.h.ChunkCount
	cc := newChunkCipher(fg.keys, fg.hh, n)
	cc.m = m
	off := 12 + len(fg.core)
	var out []byte
	for i := uint64(0); i < uint64(n); i++ {
		pt, err := cc.open(nil, i, archive[off:off+ChunkWire])
		if err != nil {
			t.Fatal("forger open", i, err)
		}
		out = append(out, pt...)
		off += ChunkWire
	}
	return out
}

// block encodes one data-section block.
func block(codec byte, logical uint32, body []byte) []byte {
	var h [BlockHeader]byte
	h[0] = codec
	binary.BigEndian.PutUint32(h[1:], logical)
	binary.BigEndian.PutUint32(h[5:], uint32(len(body)))
	return append(h[:], body...)
}

// stream assembles a plaintext stream from a catalogue (M is recomputed) and
// a data section, zero-padded to exactly n chunks.
func stream(t testing.TB, c *Catalogue, data []byte, n uint32) ([]byte, uint32) {
	t.Helper()
	b := c.Encode()
	if c.M == 0 {
		c.M = uint32((len(b) + ChunkBytes - 1) / ChunkBytes)
		b = c.Encode()
	}
	meta := make([]byte, int(c.M)*ChunkBytes)
	copy(meta, b)
	out := append(meta, data...)
	if len(out) > int(n)*ChunkBytes {
		t.Fatalf("forged stream too long: %d > %d", len(out), int(n)*ChunkBytes)
	}
	return append(out, make([]byte, int(n)*ChunkBytes-len(out))...), c.M
}

func signOptions() *mldsa.Options { return &mldsa.Options{Context: SignContext} }

func runtimeVersion() string { return runtime.Version() }
