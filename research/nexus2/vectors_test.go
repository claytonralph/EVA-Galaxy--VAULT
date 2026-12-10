//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
)

// Independent interoperability vectors (specification §13). Generated only
// when NX2_VECTORS_DIR is set; consumed by tools/nx2_independent.py.

type vecCase struct {
	File          string `json:"file"`
	Mode          int    `json:"mode"`
	Password      string `json:"password,omitempty"`
	RecipientSeed string `json:"recipient_seed,omitempty"`
	Expect        string `json:"expect"` // ok | public | credential | content | codec
	ListingDigest string `json:"listing_digest,omitempty"`
	Note          string `json:"note"`
}

// ListingDigest = SHA-256 over catalogue-order entries:
// kind ‖ u16 len ‖ path ‖ [file: u64 size ‖ SHA-256(content)].
func listingDigest(src *memSource) string {
	plan, _ := PlanArchive(context.Background(), src, Options{})
	h := sha256.New()
	for _, e := range plan.Cat.Entries {
		h.Write([]byte{e.Kind})
		binary.Write(h, binary.BigEndian, uint16(len(e.Path)))
		h.Write([]byte(e.Path))
		if e.Kind == KindFile {
			binary.Write(h, binary.BigEndian, e.Size)
			h.Write(e.Digest[:])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestGenerateVectors(t *testing.T) {
	dir := os.Getenv("NX2_VECTORS_DIR")
	if dir == "" {
		t.Skip("set NX2_VECTORS_DIR to generate interoperability vectors")
	}
	adir := filepath.Join(dir, "archives")
	if err := os.MkdirAll(adir, 0o755); err != nil {
		t.Fatal(err)
	}
	r, _ := hpke.MLKEM768X25519().GenerateKey()
	rseed, _ := r.Bytes()
	other, _ := hpke.MLKEM768X25519().GenerateKey()
	oseed, _ := other.Bytes()
	fx := []modeFixture{
		{credential.Personal, credential.Factors{Password: pw(t, "public nx2 personal")}, credential.Factors{Password: pw(t, "public nx2 personal")}, credential.Factors{}},
		{credential.Quantum, credential.Factors{Recipient: r.PublicKey()}, credential.Factors{Private: r}, credential.Factors{}},
		{credential.Fortress, credential.Factors{Password: pw(t, "public nx2 fortress"), Recipient: r.PublicKey()}, credential.Factors{Password: pw(t, "public nx2 fortress"), Private: r}, credential.Factors{}},
	}
	pwOf := map[credential.Mode]string{credential.Personal: "public nx2 personal", credential.Fortress: "public nx2 fortress"}
	var cases []vecCase
	add := func(name string, a []byte, f modeFixture, expect, listing, note string, wrongPW bool, seed []byte) {
		if err := os.WriteFile(filepath.Join(adir, name), a, 0o644); err != nil {
			t.Fatal(err)
		}
		c := vecCase{File: "archives/" + name, Mode: int(f.mode), Expect: expect, ListingDigest: listing, Note: note}
		if p, ok := pwOf[f.mode]; ok {
			c.Password = p
			if wrongPW {
				c.Password = p + "!"
			}
		}
		if f.mode != credential.Personal {
			if seed == nil {
				seed = rseed
			}
			c.RecipientSeed = hex.EncodeToString(seed)
		}
		cases = append(cases, c)
	}
	modes := map[credential.Mode]string{credential.Personal: "personal", credential.Quantum: "quantum", credential.Fortress: "fortress"}
	type opt struct {
		name string
		o    Options
	}
	opts := []opt{{"raw", Options{}}, {"padme", Options{Pad: true}}}
	if DefaultCodec != nil {
		opts = append(opts, opt{"zstd", Options{Compress: true, Codec: DefaultCodec}}, opt{"zstd-padme", Options{Compress: true, Pad: true, Codec: DefaultCodec}})
	}
	for _, f := range fx {
		for _, o := range opts {
			src := fixtureSource()
			a, _, _ := build(t, f, src, o.o)
			expect := "ok"
			add(modes[f.mode]+"-"+o.name+".egvx", a, f, expect, listingDigest(src), "fixture tree, "+o.name, false, nil)
		}
	}
	q := fx[1]
	empty := &memSource{files: map[string][]byte{}}
	a, _, _ := build(t, q, empty, Options{})
	add("quantum-empty.egvx", a, q, "ok", listingDigest(empty), "no entries: one zero data chunk", false, nil)
	one := &memSource{files: map[string][]byte{"z": {}}}
	a, _, _ = build(t, q, one, Options{Pad: true})
	add("quantum-empty-file.egvx", a, q, "ok", listingDigest(one), "single empty file", false, nil)
	exact := &memSource{files: map[string][]byte{"exact.bin": pattern(BlockLogical, 4)}}
	a, _, _ = build(t, q, exact, Options{})
	add("quantum-exact-block.egvx", a, q, "ok", listingDigest(exact), "file of exactly one block", false, nil)

	// Credential failures (class C).
	base, _, _ := build(t, fx[0], smallSource(), Options{})
	add("personal-wrong-password.egvx", base, fx[0], "credential", "", "wrong password", true, nil)
	qa, qplan, qres := build(t, q, smallSource(), Options{})
	add("quantum-wrong-recipient.egvx", qa, q, "credential", "", "wrong recipient key", false, oseed)
	fa, _, _ := build(t, fx[2], smallSource(), Options{})
	add("fortress-wrong-recipient.egvx", fa, fx[2], "credential", "", "right password, wrong key", false, oseed)
	add("fortress-wrong-password.egvx", fa, fx[2], "credential", "", "right key, wrong password", true, nil)

	// Public failures (class P).
	coreLen := len(qres.Header.Encode())
	n := int(qres.Header.ChunkCount)
	mut := func(fn func([]byte) []byte) []byte { return fn(bytes.Clone(qa)) }
	pub := map[string][]byte{
		"public-truncated.egvx":     qa[:len(qa)-1],
		"public-trailing.egvx":      append(bytes.Clone(qa), 0),
		"public-signature.egvx":     mut(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }),
		"public-core-bit.egvx":      mut(func(b []byte) []byte { b[40] ^= 1; return b }),
		"public-chunk-bit.egvx":     mut(func(b []byte) []byte { b[chunkOff(coreLen, n-1)+9] ^= 1; return b }),
		"public-drop-last-chunk.egvx": append(bytes.Clone(qa[:chunkOff(coreLen, n-1)]), qa[len(qa)-TrailerBytes:]...),
		"public-magic.egvx":         mut(func(b []byte) []byte { b[7] = '1'; return b }),
	}
	other4, _, _ := build(t, q, smallSource(), Options{})
	pub["public-core-swap.egvx"] = mut(func(b []byte) []byte { copy(b[12:12+coreLen], other4[12:12+coreLen]); return b })
	for name, b := range pub {
		add(name, b, q, "public", "", name, false, nil)
	}

	// Content failures (class C-content): validly encrypted and signed.
	fg := newForger(t, qa, q)
	pt := fg.plaintext(t, qa, qplan.Cat.M)
	chunk := func(b []byte, i int) []byte { o := chunkOff(coreLen, i); return b[o : o+ChunkWire] }
	resealed := func(p []byte) []byte { return fg.seal(t, p, qplan.Cat.M) }
	reorder := func() []byte {
		b := resealed(pt)
		x := bytes.Clone(chunk(b, 1))
		copy(chunk(b, 1), chunk(b, 2))
		copy(chunk(b, 2), x)
		return resign(t, fg, b, coreLen, n)
	}
	content := map[string][]byte{
		"content-reorder.egvx":        reorder(),
		"content-duplicate.egvx":      func() []byte { b := resealed(pt); copy(chunk(b, 2), chunk(b, 1)); return resign(t, fg, b, coreLen, n) }(),
		"content-meta-as-data.egvx":   func() []byte { b := resealed(pt); copy(chunk(b, 1), chunk(b, 0)); return resign(t, fg, b, coreLen, n) }(),
		"content-cross-archive.egvx":  func() []byte { b := resealed(pt); copy(chunk(b, 1), chunk(other4, 1)); return resign(t, fg, b, coreLen, n) }(),
		"content-nonzero-padding.egvx": func() []byte { p := bytes.Clone(pt); p[len(p)-1] = 1; return resealed(p) }(),
		"content-meta-padding.egvx":   func() []byte { p := bytes.Clone(pt); p[int(qplan.Cat.M)*ChunkBytes-1] = 1; return resealed(p) }(),
		"content-catalogue-total.egvx": func() []byte { p := bytes.Clone(pt); p[27] ^= 1; return resealed(p) }(),
		"content-file-digest.egvx": func() []byte {
			p := bytes.Clone(pt)
			c, _ := ParseCatalogue(p[:int(qplan.Cat.M)*ChunkBytes])
			c.Entries[len(c.Entries)-1].Digest[0] ^= 1
			copy(p, c.Encode())
			return resealed(p)
		}(),
		"content-data-byte.egvx": func() []byte {
			p := bytes.Clone(pt)
			p[int(qplan.Cat.M)*ChunkBytes+BlockHeader+3] ^= 1
			return resealed(p)
		}(),
		"content-unknown-codec.egvx": func() []byte { p := bytes.Clone(pt); p[int(qplan.Cat.M)*ChunkBytes] = 9; return resealed(p) }(),
	}
	for name, b := range content {
		add(name, b, q, "content", "", name, false, nil)
	}
	// Name-policy forgeries: whole catalogues built by hand, validly sealed.
	names := map[string]string{
		"content-name-nfd.egvx":       "é.txt",
		"content-name-device.egvx":    "aux.txt",
		"content-name-traversal.egvx": "../x",
		"content-name-shortname.egvx": "PROGRA~1",
		"content-name-bidi.egvx":      "a‮b",
	}
	for file, name := range names {
		c := &Catalogue{NamePolicy: NamePolicyV1, Entries: []Entry{{Kind: KindDirectory, Path: name}}}
		p, m := stream(t, c, nil, uint32(n))
		add(file, fg.seal(t, p, m), q, "content", "", "name "+name, false, nil)
	}
	{ // case collision
		c := &Catalogue{NamePolicy: NamePolicyV1, Entries: []Entry{{Kind: KindDirectory, Path: "Readme"}, {Kind: KindDirectory, Path: "readme"}}}
		p, m := stream(t, c, nil, uint32(n))
		add("content-name-case-collision.egvx", fg.seal(t, p, m), q, "content", "", "Readme vs readme", false, nil)
	}
	{ // Cherokee: case collision that depends on the CaseFolding.txt representative
		c := &Catalogue{NamePolicy: NamePolicyV1, Entries: []Entry{{Kind: KindDirectory, Path: "Ꭰ"}, {Kind: KindDirectory, Path: "ꭰ"}}}
		p, m := stream(t, c, nil, uint32(n))
		add("content-name-cherokee-collision.egvx", fg.seal(t, p, m), q, "content", "", "U+13A0 vs U+AB70", false, nil)
	}

	// Known-answer tables.
	rk := Keys{Meta: bytes.Repeat([]byte{0x11}, 32), Data: bytes.Repeat([]byte{0x22}, 32)}
	var segs []map[string]string
	for _, role := range []byte{RoleMeta, RoleData} {
		for _, s := range []uint32{0, 1, 65535} {
			k := rk.Data
			if role == RoleMeta {
				k = rk.Meta
			}
			sk, _ := SegmentKey(k, role, s)
			segs = append(segs, map[string]string{"role": string(role), "segment": hex.EncodeToString(binary.BigEndian.AppendUint32(nil, s)), "key": hex.EncodeToString(sk)})
		}
	}
	hh := sha256.Sum256([]byte("NX2 KAT HH"))
	nonce := Nonce(0x0102030405060708)
	var nameDecisions []map[string]any
	for _, s := range []string{"a", "docs/über/naïve.txt", "日本語.dat", "CON", "com¹", "con-tents", "x~1", "x~y", "a/../b", "trail.", " lead", "é", "Ω", "Ꭰ", "a b", "PRN.txt", "clock$"} {
		nameDecisions = append(nameDecisions, map[string]any{"path": s, "valid": ValidPath(s), "key": hex.EncodeToString([]byte(CollisionKey(s)))})
	}
	padme := map[string]uint64{}
	for _, l := range []uint64{1, 2, 3, 8, 9, 17, 100, 1000, 1025, 65537, 2097151} {
		padme[hex.EncodeToString(binary.BigEndian.AppendUint64(nil, l))] = Padme(l)
	}
	codecName := ""
	if DefaultCodec != nil {
		codecName = DefaultCodec.Name()
	}
	out := map[string]any{
		"generator":     "research/nexus2 TestGenerateVectors (Go " + runtimeVersion() + ")",
		"codec":         codecName,
		"signer_public": hex.EncodeToString(signer(t).Public()),
		"cases":         cases,
		"kat": map[string]any{
			"role_keys": map[string]string{"meta": hex.EncodeToString(rk.Meta), "data": hex.EncodeToString(rk.Data)},
			"segment_keys": segs,
			"aad": map[string]string{"hh": hex.EncodeToString(hh[:]), "index": "0000000000000005", "n": "0000000a", "role": "D", "final": "0",
				"value": hex.EncodeToString(AAD(hh, 5, 10, RoleData, false))},
			"aad_final": hex.EncodeToString(AAD(hh, 9, 10, RoleData, true)),
			"nonce":     map[string]string{"index": "0102030405060708", "value": hex.EncodeToString(nonce[:])},
			"names":     nameDecisions,
			"padme":     padme,
			"fixture_catalogue": hex.EncodeToString(func() []byte { p, _ := PlanArchive(context.Background(), fixtureSource(), Options{}); return p.catalogue }()),
		},
	}
	j, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(filepath.Join(dir, "vectors.json"), j, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d archive vectors written", len(cases))
}

func resign(t testing.TB, fg *forger, b []byte, coreLen, n int) []byte {
	d := sha256.New()
	d.Write([]byte(streamLabel))
	d.Write(b[12+coreLen : len(b)-TrailerBytes])
	var sd [32]byte
	d.Sum(sd[:0])
	sig, err := fg.sk.sk.SignDeterministic(Statement(fg.core, uint32(n), sd), signOptions())
	if err != nil {
		t.Fatal(err)
	}
	copy(b[len(b)-SignatureBytes:], sig)
	return b
}
