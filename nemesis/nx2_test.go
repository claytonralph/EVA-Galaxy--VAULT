//go:build go1.27

package nemesis

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
)

type memSource map[string][]byte

func (m memSource) Entries() ([]nx.SourceEntry, error) {
	var out []nx.SourceEntry
	dirs := map[string]bool{}
	for p, b := range m {
		out = append(out, nx.SourceEntry{Path: p, Size: uint64(len(b))})
		for i := range p {
			if p[i] == '/' && !dirs[p[:i]] {
				dirs[p[:i]] = true
				out = append(out, nx.SourceEntry{Path: p[:i], Dir: true})
			}
		}
	}
	return out, nil
}
func (m memSource) Open(p string) (io.ReadCloser, error) {
	b, ok := m[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

type discard struct{}

func (discard) Directory(string) error         { return nil }
func (discard) BeginFile(string, uint64) error { return nil }
func (discard) Write([]byte) error             { return nil }
func (discard) EndFile() error                 { return nil }
func (discard) Abort() error                   { return nil }

// FINALIS public laboratory identities, reproduced ONLY from the constants
// in research/finalis/main.go and internal/labidentity/catalogue.go.
func publicSeed(id string) [32]byte {
	return sha256.Sum256([]byte("VTM LABS PUBLIC TEST IDENTITY / X.VI / " + id))
}

const finalisPublicPassword = "FINALIS public demonstration password"

type fixture struct {
	raw    []byte
	pin    []byte
	signer *mldsa.PrivateKey
	pw     []byte
}

func build(t testing.TB, src memSource, rev uint32, prev [32]byte) fixture {
	t.Helper()
	seed := publicSeed("sender-alpha")
	signer, err := nx.NewSigner(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	sk, _ := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	plan, err := nx.PlanArchive(context.Background(), src, nx.Options{})
	if err != nil {
		t.Fatal(err)
	}
	pw := prepared(t, finalisPublicPassword)
	var buf bytes.Buffer
	_, err = nx.Write(context.Background(), &buf, plan, nx.SealParams{Limiter: limiter(t), Mode: credential.Personal,
		Factors: []credential.Factors{{Password: pw}}, Policy: policy(credential.Personal), Argon: argon64, Revision: rev, PreviousManifest: prev}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{raw: buf.Bytes(), pin: signer.Public(), signer: sk, pw: pw}
}

// openAll runs the complete public -> credential -> content pipeline.
func openAll(t testing.TB, fx fixture, raw []byte) (*nx.Summary, string, error) {
	ctx := context.Background()
	ins, err := nx.Inspect(ctx, bytes.NewReader(raw), uint64(len(raw)), fx.pin)
	if err != nil {
		return nil, "public", err
	}
	k, err := nx.OpenKeys(limiter(t), ins, credential.Factors{Password: fx.pw}, policy(credential.Personal))
	if err != nil {
		return nil, "credential", err
	}
	defer k.Clear()
	sum, err := nx.Extract(ctx, bytes.NewReader(raw), ins, k, nil, func(*nx.Catalogue) (nx.Stage, error) { return discard{}, nil })
	if err != nil {
		return nil, "content", err
	}
	return &sum, "", nil
}

// resign recomputes the stream digest and signs with the (public) sender key,
// modelling a malicious pinned sender or anyone holding the FINALIS seeds.
func resign(t testing.TB, fx fixture, raw []byte) []byte {
	t.Helper()
	out := bytes.Clone(raw)
	coreLen := int(binary.BigEndian.Uint32(out[8:12]))
	core := out[12 : 12+coreLen]
	trailerAt := len(out) - nx.TrailerBytes
	n := uint32((trailerAt - 12 - coreLen) / nx.ChunkWire)
	d := sha256.New()
	d.Write([]byte("EGV-NX2-LAB stream|"))
	d.Write(out[12+coreLen : trailerAt])
	var sd [32]byte
	d.Sum(sd[:0])
	sig, err := fx.signer.SignDeterministic(nx.Statement(core, n, sd), &mldsa.Options{Context: nx.SignContext})
	if err != nil {
		t.Fatal(err)
	}
	copy(out[trailerAt+nx.SignerPublic:], sig)
	return out
}

var sample = memSource{"a.txt": []byte("alpha"), "dir/b.bin": bytes.Repeat([]byte{7}, 70000), "dir/empty": {}}

// NEM-NX2-01. Requirement (§12.1 detection matrix): every single-bit change
// anywhere in the archive is rejected, both with the original signature and
// after re-signing by the pinned sender. Nothing may be accepted.
func TestReqNX2BitFlipSweep(t *testing.T) {
	fx := build(t, sample, 1, [32]byte{})
	if _, stage, err := openAll(t, fx, fx.raw); err != nil {
		t.Fatalf("baseline failed at %s: %v", stage, err)
	}
	coreLen := int(binary.BigEndian.Uint32(fx.raw[8:12]))
	offsets := []int{0, 7, 8, 11}
	for o := 12; o < 12+coreLen; o += 7 {
		offsets = append(offsets, o)
	}
	for o := 12 + coreLen; o < len(fx.raw)-nx.TrailerBytes; o += 4099 {
		offsets = append(offsets, o)
	}
	for o := len(fx.raw) - nx.TrailerBytes; o < len(fx.raw); o += 997 {
		offsets = append(offsets, o)
	}
	offsets = append(offsets, len(fx.raw)-1)
	where := map[string]int{}
	for _, o := range offsets {
		for _, resigned := range []bool{false, true} {
			m := bytes.Clone(fx.raw)
			m[o] ^= 0x01
			if resigned && o >= 12 && o < len(m)-nx.TrailerBytes {
				m = resign(t, fx, m)
			}
			if _, stage, err := openAll(t, fx, m); err == nil {
				t.Errorf("ACCEPTED bit flip at offset %d (resigned=%v)", o, resigned)
			} else {
				where[stage]++
			}
		}
	}
	t.Logf("%d mutations, all rejected; rejection stage counts: %v", 2*len(offsets), where)
	for _, cut := range []int{1, 16, nx.ChunkWire, len(fx.raw) - 12} {
		if _, _, err := openAll(t, fx, fx.raw[:len(fx.raw)-cut]); !errors.Is(err, nx.ErrPublic) {
			t.Errorf("truncation by %d: %v", cut, err)
		}
	}
	if _, _, err := openAll(t, fx, append(bytes.Clone(fx.raw), 0)); !errors.Is(err, nx.ErrPublic) {
		t.Errorf("extension: %v", err)
	}
}

// NEM-NX2-02. Characterisation: in the FINALIS harness every secret is a
// published constant. Anyone can create a fully valid, "sender-signed"
// archive with arbitrary content that the FINALIS verify/restore path
// accepts as genuine sender-alpha output. FINALIS provides NEITHER
// confidentiality NOR sender authenticity, whatever the UI shows.
func TestDemoFinalisPublicCredentialsForgery(t *testing.T) {
	forged := build(t, memSource{"README.txt": []byte("attacker-controlled content")}, 1, [32]byte{})
	sum, stage, err := openAll(t, forged, forged.raw)
	if err != nil {
		t.Fatalf("not reproduced (%s): %v", stage, err)
	}
	t.Logf("EVIDENCE: archive forged from public constants accepted as sender-alpha; pin sha256=%x; entries=%d", sha256.Sum256(forged.pin), sum.Entries)
}

// NEM-NX2-03. Characterisation (THREAT-MODEL batch 01; R-6 open): no
// freshness, rollback or revision-chain enforcement. A Core may claim any
// revision and any previous-manifest value; nothing checks them against
// prior state, and an older archive remains indistinguishable from a newer one.
func TestDemoNX2NoRollbackOrChainCheck(t *testing.T) {
	var junk [32]byte
	for i := range junk {
		junk[i] = 0xA5
	}
	old := build(t, memSource{"v.txt": []byte("version 1")}, 1, [32]byte{})
	claimed := build(t, memSource{"v.txt": []byte("version 9")}, 9, junk)
	for name, fx := range map[string]fixture{"revision 1 (older)": old, "revision 9, fabricated previous_manifest": claimed} {
		if _, stage, err := openAll(t, fx, fx.raw); err != nil {
			t.Fatalf("%s rejected at %s: %v", name, stage, err)
		}
	}
	t.Log("EVIDENCE: both archives accepted; revision/previous_manifest are unchecked labels; rollback is undetectable")
}

// NEM-NX2-04. Requirement (§8, EGV-NAME-1): hostile names are rejected and
// collision classes are detected.
func TestReqNamePolicyHostileNames(t *testing.T) {
	bad := []string{"CON", "con.txt", "Con .txt", "nul.tar.gz", "COM¹.log", "lpt9", "CONIN$", "clock$.x",
		"a/../b", "../x", "/abs", "a//b", "a/./b", "C:evil", "a\\b", "file:ads", "trail.", "trail ", " lead",
		"PROGRA~1", "café", "‮gnp.exe", "zw‍j", "nel\u0085", "tab\tx", "x\x00y", "",
		string(bytes.Repeat([]byte("a"), 256))}
	for _, p := range bad {
		if nx.ValidPath(p) {
			t.Errorf("hostile path accepted: %q", p)
		}
	}
	pairs := [][2]string{{"Straße", "STRASSE"}, {"K", "K"}, {"ǅ", "Ǆ"}, {"Ꭰ", "ꭰ"}, {"Σ", "ς"}}
	for _, p := range pairs {
		if nx.ValidPath(p[0]) && nx.ValidPath(p[1]) && nx.CollisionKey(p[0]) != nx.CollisionKey(p[1]) {
			t.Errorf("collision not detected: %q vs %q", p[0], p[1])
		}
	}
}

// NEM-NX2-05. Requirement (§7.3): catalogue grammar rejects file-as-parent,
// unsorted or colliding paths, sized directories and inconsistent totals.
func TestReqCatalogueGrammar(t *testing.T) {
	f := func(p string, n uint64) nx.Entry {
		return nx.Entry{Kind: nx.KindFile, Path: p, Size: n, Encoded: n + uint64(9*((n+(1<<20)-1)>>20))}
	}
	d := func(p string) nx.Entry { return nx.Entry{Kind: nx.KindDirectory, Path: p} }
	cases := map[string][]nx.Entry{
		"file as parent":       {f("a", 1), f("a/b", 1)},
		"unsorted":             {f("b", 1), f("a", 1)},
		"case collision":       {f("A", 1), f("a", 1)},
		"missing parent":       {f("x/y", 1)},
		"sized directory":      {{Kind: nx.KindDirectory, Path: "d", Size: 1}},
		"duplicate":            {d("d"), d("d")},
		"encoded inconsistent": {{Kind: nx.KindFile, Path: "z", Size: 5, Encoded: 5}},
	}
	for name, es := range cases {
		c := nx.Catalogue{NamePolicy: nx.NamePolicyV1, Entries: es}
		for _, e := range es {
			c.Logical += e.Size
			c.Data += e.Encoded
		}
		if c.Validate() {
			t.Errorf("%s: catalogue accepted", name)
		}
	}
	ok := nx.Catalogue{NamePolicy: nx.NamePolicyV1, Entries: []nx.Entry{d("d"), f("d/x", 3)}, Logical: 3, Data: 12}
	if !ok.Validate() {
		t.Fatal("control catalogue rejected")
	}
	ok.Logical++
	if ok.Validate() {
		t.Error("total mismatch accepted")
	}
}

// NEM-NX2-06. Requirement (§11.3/§11.4, constitution: never overwrite):
// extraction never writes through or replaces a pre-existing destination,
// including a dangling or directory symlink, and refuses non-regular
// archive inputs (FIFO, symlink) without blocking.
func TestReqExtractFileSystemHostility(t *testing.T) {
	fx := build(t, sample, 1, [32]byte{})
	tmp := t.TempDir()
	arc := filepath.Join(tmp, "a.egvx")
	if err := os.WriteFile(arc, fx.raw, 0o600); err != nil {
		t.Fatal(err)
	}
	open := func(ins *nx.Inspection) (nx.Keys, error) {
		return nx.OpenKeys(limiter(t), ins, credential.Factors{Password: fx.pw}, policy(credential.Personal))
	}
	victim := filepath.Join(tmp, "victim")
	_ = os.Mkdir(victim, 0o700)
	parent := filepath.Join(tmp, "out")
	_ = os.Mkdir(parent, 0o700)
	for _, name := range []string{"existing-file", "existing-dir"} {
		p := filepath.Join(parent, name)
		if name == "existing-file" {
			if err := os.WriteFile(p, []byte("preserve"), 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.Mkdir(p, 0700); err != nil {
				t.Fatal(err)
			}
		}
		res, err := nx.ExtractFile(context.Background(), arc, parent, name, fx.pin, open, nil, nx.Limits{}, nil)
		if err == nil || res.Published {
			t.Errorf("%s: extraction overwrote an existing name", name)
		}
	}
	for name, target := range map[string]string{"dir-symlink": victim, "dangling": filepath.Join(tmp, "nowhere")} {
		t.Run(name, func(t *testing.T) {
			if err := os.Symlink(target, filepath.Join(parent, name)); err != nil {
				if nativeSymlinkUnavailable(err) {
					t.Skipf("native symlink privilege unavailable: %v", err)
				}
				t.Fatal(err)
			}
			res, err := nx.ExtractFile(context.Background(), arc, parent, name, fx.pin, open, nil, nx.Limits{}, nil)
			if err == nil || res.Published {
				t.Errorf("%s: extraction published over an existing name", name)
			}
		})
	}
	if es, _ := os.ReadDir(victim); len(es) != 0 {
		t.Errorf("wrote through symlink into victim: %v", es)
	}
	// Control: a fresh name succeeds.
	if res, err := nx.ExtractFile(context.Background(), arc, parent, "fresh", fx.pin, open, nil, nx.Limits{}, nil); err != nil || !res.Published {
		t.Fatalf("control extraction failed: %v", err)
	}
	t.Run("archive-symlink", func(t *testing.T) {
		link := filepath.Join(tmp, "link.egvx")
		if err := os.Symlink(arc, link); err != nil {
			if nativeSymlinkUnavailable(err) {
				t.Skipf("native symlink privilege unavailable: %v", err)
			}
			t.Fatal(err)
		}
		res, err := nx.ExtractFile(context.Background(), link, parent, "via-link", fx.pin, open, nil, nx.Limits{}, nil)
		if err == nil || res.Published {
			t.Error("symlink archive accepted")
		}
	})
	t.Run("archive-fifo", func(t *testing.T) {
		fifo := filepath.Join(tmp, "fifo.egvx")
		makeNativeFIFO(t, fifo)
		done := make(chan error, 1)
		go func() {
			_, err := nx.ExtractFile(context.Background(), fifo, parent, "via-fifo", fx.pin, open, nil, nx.Limits{}, nil)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Error("FIFO archive accepted")
			}
		case <-time.After(5 * time.Second):
			t.Error("DEFECT: ExtractFile blocked on a FIFO archive input")
		}
	})
	es, _ := os.ReadDir(parent)
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	t.Logf("parent after hostile runs: %v", names)
}
