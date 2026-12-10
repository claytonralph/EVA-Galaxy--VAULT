//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// ---- §8 EGV-NAME-1 ---------------------------------------------------------

func TestNamePolicyTableExhaustiveAgreement(t *testing.T) {
	var tab nameTable
	if err := json.Unmarshal(nameTableJSON, &tab); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range tab.Ranges {
		n += int(r[1]-r[0]) + 1
	}
	if n != tab.CodePoints {
		t.Fatal("code point count", n, tab.CodePoints)
	}
	fold, nfc := policyDigests()
	if hex.EncodeToString(fold[:]) != tab.FoldDigest || hex.EncodeToString(nfc[:]) != tab.NFCDigest {
		t.Fatalf("Go (Unicode tables of x/text) disagrees with the frozen Unicode 15.1.0 table:\n fold %x\n nfc  %x", fold, nfc)
	}
}

func TestNamePolicyCases(t *testing.T) {
	accept := []string{"a", "readme.txt", "docs/über/naïve.txt", "日本語.dat", "a b", "file.tar.gz", "con-tents", "com10", "lpt", "x~y", "~", "space inside", "Ω"}
	reject := []string{"", ".", "..", "a/../b", "a//b", "/abs", "a/", " lead", "trail ", "dot.", "CON", "con.txt", "Nul", "aux.tar.gz",
		"COM1", "lpt9.log", "com¹", "CONIN$", "clock$", "a\\b", "a:b", "a*b", "a?b", `a"b`, "a<b", "a>b", "a|b",
		"PROGRA~1", "x~0", "a\x00b", "a\nb", "a​b", "a‮b", "a b", "a b", "", "\U000f0000",
		"café", "͸", string([]byte{0xff}), string(bytes.Repeat([]byte("a"), 256))}
	for _, p := range accept {
		if !ValidPath(p) {
			t.Errorf("rejected %q", p)
		}
	}
	for _, p := range reject {
		if ValidPath(p) {
			t.Errorf("accepted %q", p)
		}
	}
	deep := "a"
	for i := 1; i < MaxDepth; i++ {
		deep += "/a"
	}
	if !ValidPath(deep) || ValidPath(deep+"/a") {
		t.Error("depth cap")
	}
	if CollisionKey("\u13a0") != "\u13a0" || CollisionKey("\uab70") != "\u13a0" || CollisionKey("\u13f8") != "\u13f0" {
		t.Error("Cherokee folding deviates from CaseFolding.txt")
	}
	if CollisionKey("Straße") != CollisionKey("STRASSE") || CollisionKey("ǅ") != CollisionKey("ǆ") || CollisionKey("Å") != CollisionKey("å") {
		t.Error("collision key misses a case/canonical collision")
	}
}

// ---- §6.4 Padmé --------------------------------------------------------------

func TestPadme(t *testing.T) {
	for in, want := range map[uint64]uint64{0: 0, 1: 1, 2: 2, 3: 3, 7: 7, 8: 8, 9: 10, 17: 18, 100: 104, 1000: 1024, 1025: 1088, 65537: 67584} {
		if got := Padme(in); got != want {
			t.Errorf("Padme(%d)=%d want %d", in, got, want)
		}
	}
	// The reader's N equation distinguishes the policies whenever Padmé moves N.
	if n, _ := chunkCount(1, 8*ChunkBytes, PadNone); n != 9 {
		t.Fatal("N none", n)
	}
	if n, _ := chunkCount(1, 8*ChunkBytes, PadPadme); n != 10 {
		t.Fatal("N padme", n)
	}
	if n, _ := chunkCount(1, 0, PadNone); n != 2 {
		t.Fatal("empty archive must still have one data chunk", n)
	}
	if _, ok := chunkCount(1, 0, 9); ok {
		t.Fatal("unknown pad policy")
	}
	prev := uint64(0)
	for l := uint64(1); l < 1<<20; l++ {
		p := Padme(l)
		if p < l || p < prev || float64(p-l) > 0.12*float64(l) || Padme(p) != p {
			t.Fatalf("Padme(%d)=%d", l, p)
		}
		prev = p
	}
}

// ---- §6/§10 round trips --------------------------------------------------------

func TestRoundTripAllModes(t *testing.T) {
	for _, f := range modeFixtures(t) {
		for _, pad := range []bool{false, true} {
			src := fixtureSource()
			archive, plan, res := build(t, f, src, Options{Pad: pad})
			if archive[20] != credential.NX2LabFormatVersion || string(archive[:8]) != Magic {
				t.Fatal("container/core identifiers")
			}
			st := newMemStage()
			sum, err := extractBytes(t, context.Background(), archive, f.open, f.mode, nil, st)
			if err != nil {
				t.Fatal(f.mode, pad, err)
			}
			sameContent(t, src, st)
			if sum.Files != len(src.files) || sum.Entries != len(src.files)+len(src.dirs) || plan.N != res.Header.ChunkCount {
				t.Fatal("summary")
			}
			// Wrong credential is class C before any staging; nothing is created.
			st2 := newMemStage()
			if _, err := extractBytes(t, context.Background(), archive, f.wrong, f.mode, nil, st2); !errors.Is(err, credential.ErrCredential) || len(st2.files) != 0 {
				t.Fatal(f.mode, "wrong credential", err)
			}
		}
	}
}

func TestDeterministicPlanAndHeaderBinding(t *testing.T) {
	f := modeFixtures(t)[1]
	a1, _, r1 := build(t, f, fixtureSource(), Options{})
	a2, _, r2 := build(t, f, fixtureSource(), Options{})
	if r1.Header.ChunkCount != r2.Header.ChunkCount || len(a1) != len(a2) {
		t.Fatal("plan not deterministic")
	}
	if r1.HH == r2.HH || bytes.Equal(a1[100:200], a2[100:200]) {
		t.Fatal("two seals share HH or ciphertext: fresh FK/archive ID per seal (AM-1) violated")
	}
}

// ---- §12.1 attack matrix -------------------------------------------------------

func chunkOff(coreLen int, i int) int { return 12 + coreLen + i*ChunkWire }

func TestAttackMatrixPublicPass(t *testing.T) {
	f := modeFixtures(t)[1]
	archive, _, res := build(t, f, fixtureSource(), Options{})
	coreLen := len(res.Header.Encode())
	n := int(res.Header.ChunkCount)
	other, _, _ := build(t, f, fixtureSource(), Options{})
	mut := func(fn func(b []byte) []byte) []byte { return fn(bytes.Clone(archive)) }
	cases := map[string][]byte{
		"truncate 1 byte":            archive[:len(archive)-1],
		"truncate trailer":           archive[:len(archive)-TrailerBytes],
		"truncate last chunk":        append(bytes.Clone(archive[:chunkOff(coreLen, n-1)]), archive[len(archive)-TrailerBytes:]...),
		"incomplete (header only)":   archive[:12+coreLen],
		"trailing byte":              append(bytes.Clone(archive), 0),
		"magic":                      mut(func(b []byte) []byte { b[0] ^= 1; return b }),
		"core bit":                   mut(func(b []byte) []byte { b[40] ^= 1; return b }),
		"core length":                mut(func(b []byte) []byte { b[11]++; return b }),
		"chunk count field":          mut(func(b []byte) []byte { binary.BigEndian.PutUint32(b[12+68:], uint32(n+1)); return b }),
		"metadata chunk bit":         mut(func(b []byte) []byte { b[chunkOff(coreLen, 0)+5] ^= 1; return b }),
		"data chunk bit":             mut(func(b []byte) []byte { b[chunkOff(coreLen, n-1)+5] ^= 1; return b }),
		"tag bit":                    mut(func(b []byte) []byte { b[chunkOff(coreLen, 1)-1] ^= 1; return b }),
		"signature bit":              mut(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }),
		"sender key":                 mut(func(b []byte) []byte { b[len(b)-TrailerBytes] ^= 1; return b }),
		"swap chunks":                mut(func(b []byte) []byte { x, y := chunkOff(coreLen, 1), chunkOff(coreLen, 2); t := bytes.Clone(b[x : x+ChunkWire]); copy(b[x:], b[y:y+ChunkWire]); copy(b[y:], t); return b }),
		"duplicate chunk":            mut(func(b []byte) []byte { copy(b[chunkOff(coreLen, 2):], b[chunkOff(coreLen, 1):chunkOff(coreLen, 2)]); return b }),
		"cross-archive chunk":        mut(func(b []byte) []byte { o := chunkOff(coreLen, 1); copy(b[o:o+ChunkWire], other[o:o+ChunkWire]); return b }),
		"cross-archive core swap":    mut(func(b []byte) []byte { copy(b[12:12+coreLen], other[12:12+coreLen]); return b }),
		"cross-archive trailer swap": mut(func(b []byte) []byte { copy(b[len(b)-TrailerBytes:], other[len(other)-TrailerBytes:]); return b }),
	}
	for name, a := range cases {
		_, err := Inspect(context.Background(), bytes.NewReader(a), uint64(len(a)), signer(t).Public())
		if !errors.Is(err, ErrPublic) {
			t.Errorf("%s: public pass returned %v", name, err)
		}
	}
	// Unpinned sender: a valid archive signed by someone else is class P.
	s2, _ := NewSigner(bytes.Repeat([]byte{7}, 32))
	if _, err := Inspect(context.Background(), bytes.NewReader(archive), uint64(len(archive)), s2.Public()); !errors.Is(err, ErrPublic) {
		t.Error("unpinned sender accepted")
	}
}

// TestAttackMatrixContentLayer shows that the content layer detects
// reordering, duplication, substitution and truncation by itself, even when
// the attacker can produce a VALID signature over the forged stream (a
// malicious co-sender holding the signing key but replaying ciphertext it
// cannot re-encrypt). Every case must fail with ErrContent and stage nothing.
func TestAttackMatrixContentLayer(t *testing.T) {
	f := modeFixtures(t)[1]
	archive, _, res := build(t, f, fixtureSource(), Options{})
	other, _, _ := build(t, f, fixtureSource(), Options{})
	coreLen := len(res.Header.Encode())
	n := int(res.Header.ChunkCount)
	fg := newForger(t, archive, f)
	resign := func(b []byte) []byte {
		d := sha256.New()
		d.Write([]byte(streamLabel))
		d.Write(b[12+coreLen : len(b)-TrailerBytes])
		var sd [32]byte
		d.Sum(sd[:0])
		sig, err := fg.sk.sk.SignDeterministic(Statement(fg.core, uint32(n), sd), &mldsa.Options{Context: SignContext})
		if err != nil {
			t.Fatal(err)
		}
		copy(b[len(b)-SignatureBytes:], sig)
		return b
	}
	chunkAt := func(b []byte, i int) []byte { o := chunkOff(coreLen, i); return b[o : o+ChunkWire] }
	cases := map[string]func(b []byte){
		"reorder data chunks":     func(b []byte) { x := bytes.Clone(chunkAt(b, 1)); copy(chunkAt(b, 1), chunkAt(b, 2)); copy(chunkAt(b, 2), x) },
		"duplicate data chunk":    func(b []byte) { copy(chunkAt(b, 2), chunkAt(b, 1)) },
		"final chunk moved early": func(b []byte) { copy(chunkAt(b, 1), chunkAt(b, n-1)) },
		"meta chunk as data":      func(b []byte) { copy(chunkAt(b, 1), chunkAt(b, 0)) },
		"data chunk as meta":      func(b []byte) { copy(chunkAt(b, 0), chunkAt(b, 1)) },
		"cross-archive chunk":     func(b []byte) { copy(chunkAt(b, 1), chunkAt(other, 1)) },
		"cross-archive final":     func(b []byte) { copy(chunkAt(b, n-1), chunkAt(other, n-1)) },
		"ciphertext bit":          func(b []byte) { chunkAt(b, 2)[100] ^= 0x80 },
	}
	for name, fn := range cases {
		b := bytes.Clone(archive)
		fn(b)
		b = resign(b)
		st := newMemStage()
		_, err := extractBytes(t, context.Background(), b, f.open, f.mode, nil, st)
		if !errors.Is(err, ErrContent) {
			t.Errorf("%s: %v", name, err)
		}
		if len(st.files) != 0 && !st.aborted {
			t.Errorf("%s: staged data without abort", name)
		}
	}
}

func TestAADBindsEveryField(t *testing.T) {
	keys := Keys{Meta: bytes.Repeat([]byte{1}, 32), Data: bytes.Repeat([]byte{2}, 32)}
	hh := sha256.Sum256([]byte("hh"))
	cc := newChunkCipher(keys, hh, 10)
	cc.m = 2
	pt := make([]byte, ChunkBytes)
	ct, _ := cc.seal(nil, 5, pt)
	if _, err := cc.open(nil, 5, ct); err != nil {
		t.Fatal(err)
	}
	try := func(name string, c *chunkCipher, i uint64) {
		if _, err := c.open(nil, i, ct); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	try("other index", cc, 6)
	h2 := hh
	h2[0] ^= 1
	try("other HH", &chunkCipher{keys: keys, hh: h2, n: 10, m: 2, cache: map[[5]byte]cipher.AEAD{}}, 5)
	try("other N", &chunkCipher{keys: keys, hh: hh, n: 11, m: 2, cache: map[[5]byte]cipher.AEAD{}}, 5)
	try("other role", &chunkCipher{keys: keys, hh: hh, n: 10, m: 6, cache: map[[5]byte]cipher.AEAD{}}, 5)
	// final flag: last chunk of a 6-chunk stream vs index 5 of a 10-chunk stream.
	c6 := &chunkCipher{keys: keys, hh: hh, n: 6, m: 2, cache: map[[5]byte]cipher.AEAD{}}
	ct6, _ := c6.seal(nil, 5, pt)
	if _, err := cc.open(nil, 5, ct6); err == nil {
		t.Error("final-flag/N not bound")
	}
	// Segment and role keys are all distinct.
	seen := map[string]bool{}
	for _, r := range []byte{RoleMeta, RoleData} {
		for s := uint32(0); s < 4; s++ {
			k, err := SegmentKey(keys.Data, r, s)
			if err != nil || seen[string(k)] {
				t.Fatal("segment key collision")
			}
			seen[string(k)] = true
		}
	}
	if k1, _ := SegmentKey(keys.Meta, RoleMeta, 0); bytes.Equal(k1, keys.Meta) {
		t.Fatal("role key used directly")
	}
}

// ---- §7, §9.3 canonicality: valid crypto, invalid content ------------------------

func TestForgedContentRejected(t *testing.T) {
	f := modeFixtures(t)[1]
	src := &memSource{dirs: []string{"d"}, files: map[string][]byte{"d/a.bin": pattern(150000, 9), "e.txt": []byte("hello")}}
	archive, plan, _ := build(t, f, src, Options{})
	fg := newForger(t, archive, f)
	n := fg.h.ChunkCount
	pt := fg.plaintext(t, archive, plan.Cat.M)
	// Sanity: re-sealing the genuine plaintext is accepted.
	if _, err := extractBytes(t, context.Background(), fg.seal(t, pt, plan.Cat.M), f.open, f.mode, nil, newMemStage()); err != nil {
		t.Fatal("forger baseline:", err)
	}
	a := pattern(150000, 9)
	da := sha256.Sum256(a)
	de := sha256.Sum256([]byte("hello"))
	good := func() (*Catalogue, []byte) {
		dataA := append(block(CodecRaw, 150000, a), nil...)
		dataE := block(CodecRaw, 5, []byte("hello"))
		c := &Catalogue{NamePolicy: NamePolicyV1, Entries: []Entry{
			{Kind: KindDirectory, Path: "d"},
			{Kind: KindFile, Path: "d/a.bin", Size: 150000, Encoded: uint64(len(dataA)), Digest: da},
			{Kind: KindFile, Path: "e.txt", Size: 5, Encoded: uint64(len(dataE)), Digest: de}},
			Logical: 150005, Data: uint64(len(dataA) + len(dataE))}
		return c, append(dataA, dataE...)
	}
	{ // the hand-built baseline is also accepted
		c, d := good()
		p, m := stream(t, c, d, n)
		if _, err := extractBytes(t, context.Background(), fg.seal(t, p, m), f.open, f.mode, nil, newMemStage()); err != nil {
			t.Fatal("hand-built baseline:", err)
		}
	}
	type forge func(c *Catalogue, d []byte) ([]byte, uint32)
	full := func(c *Catalogue, d []byte) ([]byte, uint32) { return stream(t, c, d, n) }
	cases := map[string]forge{
		"nonzero data padding": func(c *Catalogue, d []byte) ([]byte, uint32) { p, m := full(c, d); p[len(p)-1] = 1; return p, m },
		"nonzero meta padding": func(c *Catalogue, d []byte) ([]byte, uint32) { p, m := full(c, d); p[ChunkBytes-1] = 1; return p, m },
		"digest mismatch":      func(c *Catalogue, d []byte) ([]byte, uint32) { c.Entries[1].Digest[0] ^= 1; return full(c, d) },
		"logical total":        func(c *Catalogue, d []byte) ([]byte, uint32) { c.Logical++; return full(c, d) },
		"data total":           func(c *Catalogue, d []byte) ([]byte, uint32) { c.Data--; return full(c, d) },
		"unknown codec":        func(c *Catalogue, d []byte) ([]byte, uint32) { d[0] = 7; return full(c, d) },
		"zstd under compress=none": func(c *Catalogue, d []byte) ([]byte, uint32) {
			d[0] = CodecZstd
			return full(c, d)
		},
		"raw encoded != logical": func(c *Catalogue, d []byte) ([]byte, uint32) { binary.BigEndian.PutUint32(d[5:], 149999); return full(c, d) },
		"non-canonical split": func(c *Catalogue, _ []byte) ([]byte, uint32) {
			d := append(block(CodecRaw, 100000, a[:100000]), block(CodecRaw, 50000, a[100000:])...)
			d = append(d, block(CodecRaw, 5, []byte("hello"))...)
			c.Entries[1].Encoded = uint64(len(d) - (BlockHeader + 5))
			c.Data = uint64(len(d))
			return full(c, d)
		},
		"unsorted entries": func(c *Catalogue, d []byte) ([]byte, uint32) {
			c.Entries[1], c.Entries[2] = c.Entries[2], c.Entries[1]
			return full(c, d)
		},
		"missing parent": func(c *Catalogue, d []byte) ([]byte, uint32) { c.Entries = c.Entries[1:]; return full(c, d) },
		"case collision": func(c *Catalogue, d []byte) ([]byte, uint32) {
			c.Entries = append(c.Entries, Entry{Kind: KindDirectory, Path: "e.TXT"})
			c.Entries[2], c.Entries[3] = c.Entries[3], c.Entries[2]
			return full(c, d)
		},
		"reserved name": func(c *Catalogue, d []byte) ([]byte, uint32) {
			c.Entries = append([]Entry{{Kind: KindDirectory, Path: "CON"}}, c.Entries...)
			return full(c, d)
		},
		"traversal name":  func(c *Catalogue, d []byte) ([]byte, uint32) { c.Entries[2].Path = "../e.txt"; return full(c, d) },
		"NFD name":        func(c *Catalogue, d []byte) ([]byte, uint32) { c.Entries[2].Path = "é.txt"; return full(c, d) },
		"M too large": func(c *Catalogue, d []byte) ([]byte, uint32) {
			// Declares two metadata chunks for a catalogue that fits in one.
			c.Entries = c.Entries[2:]
			c.Logical, c.Data, c.M = 5, BlockHeader+5, 2
			return full(c, block(CodecRaw, 5, []byte("hello")))
		},
		"N not canonical": func(c *Catalogue, d []byte) ([]byte, uint32) {
			// Declares a shorter data section than the chunk count requires.
			c.Entries = c.Entries[2:]
			c.Logical, c.Data = 5, BlockHeader+5
			return full(c, block(CodecRaw, 5, []byte("hello")))
		},
		"reserved flags": func(c *Catalogue, d []byte) ([]byte, uint32) {
			p, m := full(c, d)
			p[catalogueFixed+1] = 1
			return p, m
		},
	}
	for name, fn := range cases {
		c, d := good()
		p, m := fn(c, bytes.Clone(d))
		st := newMemStage()
		_, err := extractBytes(t, context.Background(), fg.seal(t, p, m), f.open, f.mode, nil, st)
		if !errors.Is(err, ErrContent) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ---- §11 transactional extraction, cancellation, crash ---------------------------

func writeArchive(t testing.TB, dir string, f modeFixture, src Source, opt Options) string {
	t.Helper()
	plan, err := PlanArchive(context.Background(), src, opt)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "fixture.egvx")
	if _, err := CreateFile(context.Background(), p, plan, sealParams(t, f), signer(t)); err != nil {
		t.Fatal(err)
	}
	return p
}

func opener(t testing.TB, f modeFixture) Opener {
	return func(ins *Inspection) (Keys, error) { return OpenKeys(limiter(t), ins, f.open, policy(f.mode)) }
}

func listDir(t testing.TB, d string) []string {
	es, _ := os.ReadDir(d)
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func TestExtractFileTransaction(t *testing.T) {
	f := modeFixtures(t)[1]
	dir := t.TempDir()
	src := fixtureSource()
	archive := writeArchive(t, dir, f, src, Options{Pad: true})
	if _, err := CreateFile(context.Background(), archive, &Plan{}, sealParams(t, f), signer(t)); !errors.Is(err, ErrStage) {
		t.Fatal("CreateFile replaced an existing archive")
	}
	out := t.TempDir()
	j, err := resource.OpenLifecycleJournal(filepath.Join(dir, "nx2.vj01"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	res, err := ExtractFile(context.Background(), archive, out, "restored", signer(t).Public(), opener(t, f), nil, Limits{}, j)
	if err != nil || !res.Published || res.Residue != "" {
		t.Fatal(res, err)
	}
	for p, b := range src.files {
		got, err := os.ReadFile(filepath.Join(out, "restored", filepath.FromSlash(p)))
		if err != nil || !bytes.Equal(got, b) {
			t.Fatal("restored content", p, err)
		}
	}
	if st, _ := os.Stat(filepath.Join(out, "restored", "empty-dir")); st == nil || !st.IsDir() {
		t.Fatal("empty directory not restored")
	}
	// No replacement: the same destination again fails before staging.
	if _, err := ExtractFile(context.Background(), archive, out, "restored", signer(t).Public(), opener(t, f), nil, Limits{}, j); err == nil {
		t.Fatal("overwrote destination")
	}
	// A symlink at the destination is refused. Never test a nonexistent
	// destination after symlink creation fails due to Windows privileges.
	expectedEntries := 1
	t.Run("destination-symlink", func(t *testing.T) {
		link := filepath.Join(out, "link")
		if err := os.Symlink(dir, link); err != nil {
			if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(1314)) {
				t.Skipf("symlink privilege unavailable: %v", err)
			}
			t.Fatal(err)
		}
		expectedEntries++
		if _, err := ExtractFile(context.Background(), archive, out, "link", signer(t).Public(), opener(t, f), nil, Limits{}, j); err == nil {
			t.Fatal("followed destination symlink")
		}
		if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Fatal("destination alias changed", err)
		}
	})
	// Local quota is applied to the authenticated catalogue before staging.
	if _, err := ExtractFile(context.Background(), archive, out, "quota", signer(t).Public(), opener(t, f), nil, Limits{MaxLogical: 10}, j); !errors.Is(err, ErrStage) {
		t.Fatal("quota not applied", err)
	}
	if names := listDir(t, out); len(names) != expectedEntries {
		t.Fatal("unexpected entries in destination parent", names)
	}
	snap, err := j.Snapshot()
	if err != nil || snap.Pending != 0 || snap.Retained != 0 {
		t.Fatal("journal not clean", snap, err)
	}
}

// The Prototype.8 lesson: cancellation must be reported as cancellation,
// never as tampering or identity mismatch, at every phase.
func TestCancellationIsClassified(t *testing.T) {
	f := modeFixtures(t)[1]
	archive, _, _ := build(t, f, fixtureSource(), Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Inspect(ctx, bytes.NewReader(archive), uint64(len(archive)), signer(t).Public()); !errors.Is(err, ErrCancelled) {
		t.Fatal("inspect cancel:", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	st := newMemStage()
	calls := 0
	st.onWrite = func() {
		if calls++; calls == 2 {
			cancel2()
		}
	}
	if _, err := extractBytes(t, ctx2, archive, f.open, f.mode, nil, st); !errors.Is(err, ErrCancelled) || !st.aborted {
		t.Fatal("extract cancel:", err, st.aborted)
	}
	if _, err := PlanArchive(ctx, fixtureSource(), Options{}); !errors.Is(err, ErrCancelled) {
		t.Fatal("plan cancel:", err)
	}
	// File-level transaction: cancel during staging leaves nothing.
	dir, out := t.TempDir(), t.TempDir()
	p := writeArchive(t, dir, f, fixtureSource(), Options{})
	ctx3, cancel3 := context.WithCancel(context.Background())
	op := func(ins *Inspection) (Keys, error) { k, err := opener(t, f)(ins); cancel3(); return k, err }
	res, err := ExtractFile(ctx3, p, out, "x", signer(t).Public(), op, nil, Limits{}, nil)
	if !errors.Is(err, ErrCancelled) || res.Published || len(listDir(t, out)) != 0 {
		t.Fatal("file cancel:", err, res, listDir(t, out))
	}
}

func TestSourceChangeBetweenPasses(t *testing.T) {
	f := modeFixtures(t)[1]
	for name, mut := range map[string]func(string, int, []byte) []byte{
		"content changed": func(p string, n int, b []byte) []byte {
			if n == 2 && len(b) > 0 {
				b[0] ^= 1
			}
			return b
		},
		"file grew":   func(p string, n int, b []byte) []byte { return append(b, 'x') },
		"file shrank": func(p string, n int, b []byte) []byte { if n == 2 && len(b) > 0 { return b[1:] }; return b },
	} {
		src := fixtureSource()
		src.mutate = mut
		plan, err := PlanArchive(context.Background(), src, Options{})
		if name == "file grew" {
			if !errors.Is(err, ErrSource) {
				t.Fatal(name, "plan accepted a growing file", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if _, err := Write(context.Background(), &buf, plan, sealParams(t, f), signer(t)); !errors.Is(err, ErrSource) {
			t.Error(name, err)
		}
	}
	if _, err := PlanArchive(context.Background(), &memSource{files: map[string][]byte{"a/b": nil}}, Options{}); !errors.Is(err, ErrSource) {
		t.Error("missing parent accepted at plan time")
	}
	if _, err := PlanArchive(context.Background(), &memSource{files: map[string][]byte{"A": nil, "a": nil}}, Options{}); !errors.Is(err, ErrSource) {
		t.Error("case collision accepted at plan time")
	}
	if _, err := PlanArchive(context.Background(), fixtureSource(), Options{Compress: true}); !errors.Is(err, ErrSource) {
		t.Error("compression requested without a codec")
	}
}

// ---- §9 Zstandard frame profile (pure Go part) -------------------------------

func TestZstdFrameProfile(t *testing.T) {
	// Hand-built frame headers (RFC 8878 §3.1.1); bodies are irrelevant here.
	hdr := func(fhd byte, rest ...byte) []byte {
		b := []byte{0x28, 0xB5, 0x2F, 0xFD, fhd}
		return append(append(b, rest...), 0, 0, 0)
	}
	// Single segment, FCS 1 byte = 200.
	if !CheckZstdFrame(hdr(0x20, 200), 200) {
		t.Fatal("valid single-segment frame rejected")
	}
	// FCS 2 bytes (value+256), window descriptor 1 MiB (exp 10, mant 0 -> 0x50).
	if !CheckZstdFrame(hdr(0x40, 0x50, 0x00, 0x01), 512) {
		t.Fatal("valid windowed frame rejected")
	}
	type tc struct {
		b       []byte
		logical uint32
	}
	for name, c := range map[string]tc{
		"skippable":     {[]byte{0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0, 0}, 200},
		"FCS mismatch":  {hdr(0x20, 199), 200},
		"FCS absent":    {hdr(0x00, 0x50), 200},
		"checksum flag": {hdr(0x24, 200), 200},
		"dictionary ID": {hdr(0x21, 1, 200), 200},
		"reserved bit":  {hdr(0x28, 200), 200},
		"unused bit":    {hdr(0x30, 200), 200},
		"window 2 MiB":  {hdr(0x40, 0x58, 0x00, 0x01), 512},
		"header only":   {[]byte{0x28, 0xB5, 0x2F, 0xFD, 0x20, 200}, 200},
		"short":         {[]byte{0x28, 0xB5}, 200},
	} {
		if CheckZstdFrame(c.b, c.logical) {
			t.Errorf("%s accepted", name)
		}
	}
}
