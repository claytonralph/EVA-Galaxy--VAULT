//go:build go1.27

package credential

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"testing"
	"unicode/utf8"
)

type vecCase struct {
	Name          string            `json:"name"`
	Header        string            `json:"header"`
	Policy        map[string]uint64 `json:"policy"`
	PasswordRaw   string            `json:"password_raw,omitempty"`
	RecipientSeed string            `json:"recipient_seed,omitempty"`
	Expect        string            `json:"expect"` // open | credential | admission
	FileKey       string            `json:"file_key,omitempty"`
	CapsuleKeys   []string          `json:"capsule_keys,omitempty"`
}

// malformedEncHeader builds a Core whose only slot has an all-zero (low-order
// X25519) encapsulation and a Tcom/wrap made with the PUBLIC all-zero export,
// as in the TRINITY II fail-closed review reproduction. FORTRESS adds a
// password the attacker knows.
func malformedEncHeader(t *testing.T, mode Mode, password []byte) (*Header, []byte) {
	h := &Header{Mode: mode, Revision: 1, ChunkBytes: ChunkBytes, ChunkCount: 1, Slots: []Slot{{Type: mode, Enc: make([]byte, XWingEncBytes)}}}
	rand.Read(h.Slots[0].RecipFP[:])
	if mode == Fortress {
		h.PasswordPolicy = PasswordPolicyID
		h.Slots[0].Argon = a64
		rand.Read(h.Slots[0].Salt[:])
	}
	rand.Read(h.ArchiveID[:])
	ctx := h.slotCtx(0)
	var pwKey []byte
	if mode == Fortress {
		pwKey = argonKey(password, &h.Slots[0])
	}
	ks := slotKS(mode, pwKey, make([]byte, 32))
	kenc, tcom := wrapKeys(ks, ctx)
	key := make([]byte, 32)
	rand.Read(key)
	copy(h.Slots[0].Tcom[:], tcom)
	copy(h.Slots[0].Wrapped[:], gcm(kenc).Seal(nil, zeroNonce[:], key, ctx[:]))
	copy(h.Commitment[:], commitOf(h, key))
	return h, key
}

func TestEmitInteropVectors(t *testing.T) {
	path := os.Getenv("VAULT_LAB04_VECTORS")
	if path == "" {
		t.Skip("set VAULT_LAB04_VECTORS to write vectors")
	}
	hx := hex.EncodeToString
	seed := func(k hpke.PrivateKey) string { b, _ := k.Bytes(); return hx(b) }
	pol := func(p Policy) map[string]uint64 {
		return map[string]uint64{"mode": uint64(p.ExpectedMode), "max_slots": uint64(p.MaxSlots), "max_memory_kib": uint64(p.MaxMemoryKiB), "max_work": p.MaxWorkKiBPasses}
	}
	var out []vecCase
	add := func(name string, h *Header, p Policy, raw string, r hpke.PrivateKey) {
		f := Factors{}
		if raw != "" {
			f.Password, _ = PreparePassword([]byte(raw))
		}
		if r != nil {
			f.Private = r
		}
		key, err := openFileKey(limiter(t), h, f, p)
		v := vecCase{Name: name, Header: hx(h.Encode()), Policy: pol(p), PasswordRaw: hx([]byte(raw))}
		if r != nil {
			v.RecipientSeed = seed(r)
		}
		switch err {
		case nil:
			v.Expect, v.FileKey = "open", hx(key)
			s, _ := newSchedule(key, h, PurposeOpen)
			d, m, _ := s.CapsuleKeys()
			s.Close()
			v.CapsuleKeys = []string{hx(d), hx(m)}
		case ErrCredential:
			v.Expect = "credential"
		default:
			v.Expect = "admission"
		}
		out = append(out, v)
	}
	r1, r2, rw := recipient(t), recipient(t), recipient(t)
	_, hP := create(t, Personal, []Factors{{Password: pw(t, "café  horse")}, {Password: pw(t, "second")}})
	add("personal slot0 NFD+nbsp input", hP, policy(Personal), "café  horse", nil)
	add("personal slot1", hP, policy(Personal), "second", nil)
	add("personal wrong", hP, policy(Personal), "Second", nil)
	_, hQ := create(t, Quantum, []Factors{{Recipient: r1.PublicKey()}, {Recipient: r2.PublicKey()}})
	add("quantum r1", hQ, policy(Quantum), "", r1)
	add("quantum r2", hQ, policy(Quantum), "", r2)
	add("quantum wrong", hQ, policy(Quantum), "", rw)
	_, hF := create(t, Fortress, []Factors{{Password: pw(t, "fortress pw"), Recipient: r1.PublicKey()}, {Password: pw(t, "fortress two"), Recipient: r2.PublicKey()}})
	add("fortress slot0 both", hF, policy(Fortress), "fortress pw", r1)
	add("fortress slot1 both", hF, policy(Fortress), "fortress two", r2)
	add("fortress cross factors (pw0 + r2)", hF, policy(Fortress), "fortress pw", r2)
	add("fortress wrong recipient", hF, policy(Fortress), "fortress pw", rw)
	add("fortress wrong password", hF, policy(Fortress), "fortress PW", r1)
	add("fortress password only", hF, policy(Fortress), "fortress pw", nil)
	add("quantum given password", hQ, policy(Quantum), "x", r1)
	hm, _ := malformedEncHeader(t, Quantum, nil)
	add("FAIL-CLOSED quantum small-order enc (class P), public dummy key", hm, policy(Quantum), "", rw)
	hmf, _ := malformedEncHeader(t, Fortress, pw(t, "known"))
	add("FAIL-CLOSED fortress small-order enc (class P), known password", hmf, policy(Fortress), "known", rw)
	mutate := func(src *Header, f func(*Header)) *Header { d, _ := Decode(src.Encode()); f(d); return d }
	add("chunk count changed (contentCtx, CoreFull)", mutate(hP, func(d *Header) { d.ChunkCount = 4 }), policy(Personal), "second", nil)
	add("recipient fingerprint changed", mutate(hQ, func(d *Header) { d.Slots[0].RecipFP[3] ^= 1 }), policy(Quantum), "", r1)
	add("sibling slot wrapped byte changed", mutate(hP, func(d *Header) { d.Slots[0].Wrapped[30] ^= 1 }), policy(Personal), "second", nil)
	add("password policy byte 2", mutate(hP, func(d *Header) { d.PasswordPolicy = 2 }), policy(Personal), "second", nil)
	add("quantum with password policy 1", mutate(hQ, func(d *Header) { d.PasswordPolicy = 1 }), policy(Quantum), "", r1)
	add("argon memory 32 MiB", mutate(hP, func(d *Header) { d.Slots[0].Argon.MemoryKiB = 32768 }), policy(Personal), "second", nil)
	add("revision 0", mutate(hP, func(d *Header) { d.Revision = 0 }), policy(Personal), "second", nil)
	add("revision 2 without manifest", mutate(hP, func(d *Header) { d.Revision = 2 }), policy(Personal), "second", nil)
	add("revision 2 with manifest (Commit mismatch)", mutate(hP, func(d *Header) { d.Revision = 2; d.PreviousManifest[5] = 9 }), policy(Personal), "second", nil)
	add("chunk size changed", mutate(hP, func(d *Header) { d.ChunkBytes = 65536 }), policy(Personal), "second", nil)
	big := ArgonProfile{MemoryKiB: 262144, Passes: 3, Lanes: 4}
	_, hB, err := newLabForTest(limiter(t), CreateParams{Mode: Personal, Revision: 1, ChunkCount: 1, Argon: big}, []Factors{{Password: pw(t, "big")}, {Password: pw(t, "big2")}}, policy(Personal))
	if err != nil {
		t.Fatal(err)
	}
	add("personal 256MiB x2 at aggregate ceiling", hB, policy(Personal), "big2", nil)
	lowWork := policy(Personal)
	lowWork.MaxWorkKiBPasses = 1572863
	add("aggregate work over caller ceiling", hB, lowWork, "big2", nil)
	lowMem := policy(Personal)
	lowMem.MaxMemoryKiB = 131072
	add("slot memory over caller ceiling", hB, lowMem, "big2", nil)
	oneSlot := policy(Personal)
	oneSlot.MaxSlots = 1
	add("slot count over caller limit", hP, oneSlot, "second", nil)
	add("declared mode differs from local policy", hP, policy(Fortress), "second", r1)

	type rawCase struct{ Name, Header string }
	set := func(b []byte, i int, v byte) []byte { c := bytes.Clone(b); c[i] = v; return c }
	e := hP.Encode()
	var rc []rawCase
	for name, b := range map[string][]byte{"truncated": e[:len(e)-1], "trailing": append(bytes.Clone(e), 0),
		"slot count field 9": set(e, 72, 9), "version 3": set(e, 8, 3), "mode 4": set(e, 10, 4), "slot type": set(e, PrefixBytes, 2)} {
		if _, err := Decode(b); err == nil {
			t.Fatal(name)
		}
		rc = append(rc, rawCase{name, hx(b)})
	}

	type pwCase struct{ Raw, Prepared string }
	var pc []pwCase
	for _, s := range [][]byte{[]byte("correct horse"), []byte("café"), []byte("a b c　d"), []byte("ＡＢＣ"),
		[]byte("Å ngstrom"), []byte("가가"), []byte("\U0001F511\U0001F512"), []byte(" sp "), []byte("x\x00y"), []byte("tab\t"),
		{0xff, 0x41}, {0xed, 0xa0, 0x80}, []byte("͸"), []byte("​"), []byte("­"), []byte("İstanbul"),
		[]byte("אב abc"), []byte("\U00011f00"), []byte("\U0001fae9"), []byte("\U0001cc00"), []byte(""), []byte("\U000F0000"),
		[]byte("ẹ́"), []byte("ḍ̇"), []byte("क़"), []byte("Ω"), []byte("ﬁ"),
		bytes.Repeat([]byte("é"), 512), bytes.Repeat([]byte("é"), 513)} {
		p, err := PreparePassword(s)
		v := pwCase{Raw: hx(s), Prepared: "reject"}
		if err == nil {
			v.Prepared = hx(p)
		}
		pc = append(pc, v)
	}

	// Exhaustive single-code-point behaviour over the WHOLE frozen repertoire,
	// compressed as: rejected ranges, and code points whose output differs
	// from their input.
	ranges, _ := loadRepertoire()
	var rejected [][2]rune
	mapped := map[string]string{}
	total := 0
	for _, r := range ranges {
		for cp := r[0]; cp <= r[1]; cp++ {
			total++
			in := make([]byte, 4)
			in = in[:utf8.EncodeRune(in, cp)]
			outB, err := PreparePassword(in)
			if err != nil {
				if n := len(rejected); n > 0 && rejected[n-1][1] == cp-1 {
					rejected[n-1][1] = cp
				} else {
					rejected = append(rejected, [2]rune{cp, cp})
				}
				continue
			}
			if !bytes.Equal(outB, in) {
				mapped[hx(in)] = hx(outB)
			}
		}
	}
	kem, kdf, aead := suite()
	_ = kem
	info := []byte("EVA-GALAXY VAULT interop single-shot")
	ct, _ := hpke.Seal(r1.PublicKey(), kdf, aead, info, []byte("triangulation plaintext"))
	j, _ := json.MarshalIndent(map[string]any{
		"generator": "Go " + runtime.Version() + " internal/credential format 4 (A1)", "cases": out, "raw_decode_cases": rc, "password_cases": pc,
		"repertoire_exhaustive": map[string]any{"code_points": total, "rejected_ranges": rejected, "mapped": mapped},
		"hpke_single_shot":      map[string]string{"seed": seed(r1), "info": hx(info), "ciphertext": hx(ct), "plaintext": hx([]byte("triangulation plaintext"))},
	}, "", " ")
	if err := os.WriteFile(path, j, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %d core cases, %d raw, %d password, exhaustive %d code points (%d rejected ranges, %d mapped)", len(out), len(rc), len(pc), total, len(rejected), len(mapped))
}
