//go:build go1.27

package credential

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

//go:embed limits-lab-04.json
var limitsJSON []byte

var a64 = ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}

func policy(m Mode) Policy {
	return Policy{ExpectedMode: m, MaxSlots: MaxSlots, MaxMemoryKiB: 262144, MaxWorkKiBPasses: MaxOperationWorkKiBPasses}
}

func limiter(t testing.TB) *Limiter {
	l, err := NewLimiter(4, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func pw(t testing.TB, s string) []byte {
	t.Helper()
	b, err := PreparePassword([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func recipient(t testing.TB) hpke.PrivateKey {
	k, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newLabForTest seals and returns a copy of FK (package-internal only).
func newLabForTest(lim *Limiter, p CreateParams, f []Factors, pol Policy) ([]byte, *Header, error) {
	if p.Revision == 0 {
		p.Revision = 1
	}
	s, err := NewSealer(lim, p, f, pol)
	if err != nil {
		return nil, nil, err
	}
	key := append([]byte(nil), s.fk...)
	h, err := s.Finish()
	return key, h, err
}

func create(t testing.TB, m Mode, f []Factors) ([]byte, *Header) {
	t.Helper()
	k, h, err := newLabForTest(limiter(t), CreateParams{Mode: m, Revision: 1, ChunkCount: 3, Argon: a64}, f, policy(m))
	if err != nil {
		t.Fatal(err)
	}
	return k, h
}

func open(t testing.TB, h *Header, f Factors) ([]byte, error) {
	t.Helper()
	d, err := Decode(h.Encode())
	if err != nil {
		return nil, ErrAdmission
	}
	return openFileKey(limiter(t), d, f, policy(h.Mode))
}

func TestLimitsMatchSharedTable(t *testing.T) {
	var j map[string]any
	if err := json.Unmarshal(limitsJSON, &j); err != nil {
		t.Fatal(err)
	}
	num := func(k string) int { return int(j[k].(float64)) }
	want := map[string]int{
		"format_version": FormatVersion, "suite": Suite, "prefix_bytes": PrefixBytes, "commitment_bytes": CommitmentBytes,
		"min_slots": MinSlots, "max_slots": MaxSlots, "max_header_bytes": MaxHeaderBytes, "archive_id_bytes": ArchiveIDBytes,
		"manifest_digest_bytes": ManifestDigestBytes, "argon2id_passes": ArgonPasses, "argon2id_lanes": ArgonLanes,
		"argon2id_salt_bytes": ArgonSaltBytes, "argon2id_output_bytes": 32, "xwing_seed_bytes": XWingSeedBytes,
		"xwing_public_bytes": XWingPublicBytes, "xwing_enc_bytes": XWingEncBytes, "recipient_fp_bytes": RecipientFPBytes,
		"tcom_bytes": TcomBytes, "file_key_bytes": FileKeyBytes, "wrapped_bytes": WrappedBytes,
		"password_input_max_bytes": PasswordInputMaxBytes, "password_max_bytes": PasswordMaxBytes,
		"password_policy_id": PasswordPolicyID, "chunk_bytes": ChunkBytes, "max_chunk_count": MaxChunkCount,
		"nx2_lab_format_version": NX2LabFormatVersion, "nx2_chunk_bytes": NX2ChunkBytes, "nx2_min_chunk_count": NX2MinChunkCount, "nx2_lab_max_chunk_count": NX2LabMaxChunkCount,
		"max_operation_work_kib_passes": MaxOperationWorkKiBPasses, "quantum_slot_nominal_memory_kib": QuantumSlotNominalMemoryKiB,
		"ceiling_concurrent_operations": CeilingConcurrentOperations, "ceiling_concurrent_memory_kib": CeilingConcurrentMemoryKiB,
		"argon_reserve_margin_kib":  ArgonReserveMarginKiB,
		"shared_limiter_operations": SharedLimiter().maxOps, "shared_limiter_memory_kib": int(SharedLimiter().maxMemKiB),
	}
	for k, v := range want {
		if num(k) != v {
			t.Errorf("%s: table %d, Go %d", k, num(k), v)
		}
	}
	slot := j["slot_bytes"].(map[string]any)
	for m, k := range map[Mode]string{Personal: "1", Quantum: "2", Fortress: "3"} {
		if int(slot[k].(float64)) != SlotBytes(m) {
			t.Errorf("slot %s", k)
		}
	}
	for i, m := range j["argon2id_memory_kib"].([]any) {
		if uint32(m.(float64)) != argonMemoryKiB[i] {
			t.Error("argon memory table")
		}
	}
	l := j["labels"].(map[string]any)
	for k, v := range map[string]string{"fk_salt": labelFKSalt, "commit": labelCommit, "chunk": labelChunk, "meta": labelMeta,
		"enc": labelEnc, "com": labelCom, "export_context": exportContext} {
		if l[k] != v {
			t.Errorf("label %s", k)
		}
	}
	if j["format_magic"] != string(magic) || j["suite_string"] != SuiteString || MaxHeaderBytes != EncodedLen(Fortress, MaxSlots) {
		t.Error("magic, suite or maximum")
	}
}

// AM-2: the HKDF-Expand label set is prefix-free.
func TestLabelsPrefixFree(t *testing.T) {
	labels := []string{labelCommit, labelChunk, labelMeta, labelEnc, labelCom}
	for i, a := range labels {
		for j, b := range labels {
			if i != j && strings.HasPrefix(b, a) {
				t.Fatalf("%q is a prefix of %q", a, b)
			}
		}
	}
}

// The A1 derivations, recomputed here from first principles exactly as the
// ABSOLUTE I reference model writes them (02 §2; absolute_lab/slot.go).
func TestA1DerivationsMatchReferenceModel(t *testing.T) {
	r := recipient(t)
	fk, h := create(t, Fortress, []Factors{{Password: pw(t, "ref pw"), Recipient: r.PublicKey()}})
	s := &h.Slots[0]
	u := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	H := func(parts ...[]byte) []byte {
		d := sha256.New()
		for _, p := range parts {
			d.Write(p)
		}
		return d.Sum(nil)
	}
	ex := func(prk []byte, info string) []byte { k, _ := hkdf.Expand(sha256.New, prk, info, 32); return k }
	xt := func(salt, ikm []byte) []byte { k, _ := hkdf.Extract(sha256.New, ikm, salt); return k }
	content := H([]byte("EGVAULT content v2|"+SuiteString+"|"), h.ArchiveID[:], u(ChunkBytes), u(3))
	info := H([]byte("EGVAULT slot info v2|"+SuiteString+"|FORTRESS|FORTRESS|"), h.ArchiveID[:], u(0), s.Salt[:], u(3), u(65536), []byte{4}, s.RecipFP[:])
	sctx := H([]byte("EGVAULT slot ctx v2|"), info, s.Enc)
	if fp := sha256.Sum256(r.PublicKey().Bytes()); fp != s.RecipFP {
		t.Fatal("recipient fingerprint")
	}
	_, kdf, aead := suite()
	rec, err := hpke.NewRecipient(s.Enc, r, kdf, aead, info)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := rec.Export("EGVAULT slot key v2", 32)
	ks := xt(e, argon2.IDKey(pw(t, "ref pw"), s.Salt[:], 3, 65536, 4, 32)) // FORTRESS: Extract(salt=e, IKM=Argon2id)
	if !bytes.Equal(ex(ks, "com|"+string(sctx)), s.Tcom[:]) {
		t.Fatal("Tcom differs from the A1 reference definition")
	}
	got, err := gcm(ex(ks, "enc|"+string(sctx))).Open(nil, make([]byte, 12), s.Wrapped[:], sctx)
	if err != nil || !bytes.Equal(got, fk) {
		t.Fatal("wrap differs from the A1 reference definition")
	}
	prk := xt([]byte("EGVAULT FK v2"), fk)
	cf := H([]byte("EGVAULT core v2 canonical|"), h.encodeCore())
	if !bytes.Equal(ex(prk, "commit|"+string(cf)), h.Commitment[:]) {
		t.Fatal("Commit differs")
	}
	o, _ := newSchedule(fk, h, PurposeOpen)
	c, m, _ := o.CapsuleKeys()
	if !bytes.Equal(c, ex(prk, "chunk|"+string(content))) || !bytes.Equal(m, ex(prk, "meta|"+string(content))) {
		t.Fatal("content keys differ")
	}
}

func TestEncodedLengthIsExact(t *testing.T) {
	for _, m := range []Mode{Personal, Quantum, Fortress} {
		for n := MinSlots; n <= MaxSlots; n++ {
			if EncodedLen(m, n) != 73+n*SlotBytes(m)+32 {
				t.Fatal("formula")
			}
		}
	}
	_, h := create(t, Personal, []Factors{{Password: pw(t, "a")}, {Password: pw(t, "b")}})
	if got := len(h.Encode()); got != 73+2*106+32 {
		t.Fatalf("PERSONAL n=2 length %d", got)
	}
}

func TestRoundTripAllModes(t *testing.T) {
	r1, r2 := recipient(t), recipient(t)
	cases := []struct {
		m                Mode
		slots, good, bad []Factors
	}{
		{Personal, []Factors{{Password: pw(t, "alice pw")}, {Password: pw(t, "bob pw")}},
			[]Factors{{Password: pw(t, "alice pw")}, {Password: pw(t, "bob pw")}},
			[]Factors{{Password: pw(t, "alice pW")}}},
		{Quantum, []Factors{{Recipient: r1.PublicKey()}, {Recipient: r2.PublicKey()}},
			[]Factors{{Private: r1}, {Private: r2}},
			[]Factors{{Private: recipient(t)}}},
		{Fortress, []Factors{{Password: pw(t, "fort pw"), Recipient: r1.PublicKey()}},
			[]Factors{{Password: pw(t, "fort pw"), Private: r1}},
			[]Factors{{Password: pw(t, "fort pw"), Private: r2}, {Password: pw(t, "wrong"), Private: r1}}},
	}
	for _, c := range cases {
		key, h := create(t, c.m, c.slots)
		for _, g := range c.good {
			got, err := open(t, h, g)
			if err != nil || !bytes.Equal(got, key) {
				t.Fatalf("mode %d: authorised open failed: %v", c.m, err)
			}
			s, err := OpenLab(limiter(t), h, g, policy(c.m))
			if err != nil || s.Purpose() != PurposeOpen {
				t.Fatal("exported OpenLab")
			}
			s.Close()
		}
		for _, b := range c.bad {
			if _, err := open(t, h, b); err != ErrCredential {
				t.Fatalf("mode %d: bad credential gave %v", c.m, err)
			}
		}
	}
}

func TestFactorsMustMatchDeclaredMode(t *testing.T) {
	r := recipient(t)
	_, h := create(t, Fortress, []Factors{{Password: pw(t, "p"), Recipient: r.PublicKey()}})
	for _, f := range []Factors{{Password: pw(t, "p")}, {Private: r}, {}} {
		if _, err := open(t, h, f); err != ErrAdmission {
			t.Fatalf("single factor reached credential processing: %v", err)
		}
	}
	if _, err := NewSealer(limiter(t), CreateParams{Mode: Fortress, Revision: 1, Argon: a64}, []Factors{{Password: pw(t, "p")}}, policy(Fortress)); err == nil {
		t.Fatal("single-factor FORTRESS slot created")
	}
	_, hp := create(t, Personal, []Factors{{Password: pw(t, "p")}})
	if _, err := open(t, hp, Factors{Password: pw(t, "p"), Private: r}); err != ErrAdmission {
		t.Fatal("stray factor accepted")
	}
	if _, err := openFileKey(limiter(t), hp, Factors{Password: pw(t, "p")}, policy(Fortress)); err != ErrAdmission {
		t.Fatal("mode mismatch with local policy accepted")
	}
}

// K6 / commitment-before-use: an invalid credential never reaches the unwrap.
func TestInvalidCredentialNeverReachesUnwrap(t *testing.T) {
	var calls atomic.Int32
	testHookAEADOpen = func() { calls.Add(1) }
	defer func() { testHookAEADOpen = nil }()
	r := recipient(t)
	_, hp := create(t, Personal, []Factors{{Password: pw(t, "x")}, {Password: pw(t, "y")}, {Password: pw(t, "z")}})
	_, hq := create(t, Quantum, []Factors{{Recipient: r.PublicKey()}, {Recipient: recipient(t).PublicKey()}})
	_, hf := create(t, Fortress, []Factors{{Password: pw(t, "f"), Recipient: r.PublicKey()}})
	open(t, hp, Factors{Password: pw(t, "wrong")})
	open(t, hq, Factors{Private: recipient(t)})
	open(t, hf, Factors{Password: pw(t, "f"), Private: recipient(t)})
	open(t, hf, Factors{Password: pw(t, "g"), Private: r})
	if calls.Load() != 0 {
		t.Fatalf("unwrap ran %d times for invalid credentials", calls.Load())
	}
	open(t, hp, Factors{Password: pw(t, "y")})
	if calls.Load() != 1 {
		t.Fatalf("valid credential: unwrap ran %d times, want exactly 1", calls.Load())
	}
}

// Option (ii) laboratory switch: identical outcomes, still no unwrap result
// from a failed Tcom is ever used.
func TestEqualisedOptionPreservesOutcomes(t *testing.T) {
	equaliseClassC = true
	defer func() { equaliseClassC = false }()
	r := recipient(t)
	key, h := create(t, Fortress, []Factors{{Password: pw(t, "e"), Recipient: r.PublicKey()}})
	if got, err := open(t, h, Factors{Password: pw(t, "e"), Private: r}); err != nil || !bytes.Equal(got, key) {
		t.Fatal("valid")
	}
	for _, f := range []Factors{{Password: pw(t, "x"), Private: r}, {Password: pw(t, "e"), Private: recipient(t)}} {
		if _, err := open(t, h, f); err != ErrCredential {
			t.Fatal("class C")
		}
	}
	hm, _ := malformedEncHeader(t, Quantum, nil)
	skipEncapsulationCheck = true
	defer func() { skipEncapsulationCheck = false }()
	if _, err := openFileKey(limiter(t), hm, Factors{Private: recipient(t)}, policy(Quantum)); err != ErrCredential {
		t.Fatal("fail-closed under option (ii)")
	}
}

// Every small-order X25519 encoding (the 7 canonical ones and their
// non-canonical aliases with the top bit set) is refused publicly; random
// points pass.
func TestSmallOrderEncapsulationIsClassP(t *testing.T) {
	small := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
	r := recipient(t)
	_, h := create(t, Quantum, []Factors{{Recipient: r.PublicKey()}})
	if CheckEncapsulations(h) != nil {
		t.Fatal("honest encapsulation refused")
	}
	for _, x := range small {
		for _, top := range []byte{0, 0x80} {
			d, _ := Decode(h.Encode())
			b, _ := hex.DecodeString(x)
			b[31] |= top
			copy(d.Slots[0].Enc[XWingEncBytes-32:], b)
			if CheckEncapsulations(d) == nil {
				t.Fatalf("small-order point %s (top %x) admitted", x, top)
			}
			if _, err := openFileKey(limiter(t), d, Factors{Private: r}, policy(Quantum)); err != ErrAdmission {
				t.Fatal("not class P")
			}
		}
	}
}

// Each commitment fails without the other (ABSOLUTE III 03 §2).
func TestArchiveVersusSlotCommitment(t *testing.T) {
	_, h := create(t, Personal, []Factors{{Password: pw(t, "A")}, {Password: pw(t, "B")}})
	keyB := make([]byte, 32)
	rand.Read(keyB)
	// Insider holding password B rewrites slot B to wrap a different key with a
	// valid Tcom. Because slotCtx excludes other slots (CR-4), slot B is
	// internally consistent; only Commit over CoreFull rejects it.
	s := &h.Slots[1]
	ctx := h.slotCtx(1)
	kenc, tcom := wrapKeys(argonKey(pw(t, "B"), s), ctx)
	if !bytes.Equal(tcom, s.Tcom[:]) {
		t.Fatal("setup")
	}
	copy(s.Wrapped[:], gcm(kenc).Seal(nil, zeroNonce[:], keyB, ctx[:]))
	if _, err := open(t, h, Factors{Password: pw(t, "B")}); err != ErrCredential {
		t.Fatal("substituted key released: Commit not enforced")
	}
	if _, err := open(t, h, Factors{Password: pw(t, "A")}); err != ErrCredential {
		t.Fatal("modified sibling slot went undetected")
	}
}

func TestEveryCoreByteIsBound(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a credential operation per byte")
	}
	r := recipient(t)
	for _, c := range []struct {
		m    Mode
		f, g Factors
	}{
		{Personal, Factors{Password: pw(t, "p")}, Factors{Password: pw(t, "p")}},
		{Quantum, Factors{Recipient: r.PublicKey()}, Factors{Private: r}},
		{Fortress, Factors{Password: pw(t, "p"), Recipient: r.PublicKey()}, Factors{Password: pw(t, "p"), Private: r}},
	} {
		_, h := create(t, c.m, []Factors{c.f})
		enc := h.Encode()
		encStart := PrefixBytes + 1 + RecipientFPBytes
		if c.m == Fortress {
			encStart += argonParamBytes
		}
		tried := 0
		for i := range enc {
			if c.m == Fortress && i >= encStart && i < encStart+XWingEncBytes && (i-encStart)%20 != 0 {
				continue
			}
			m := bytes.Clone(enc)
			m[i] ^= 1
			tried++
			d, err := Decode(m)
			if err != nil {
				continue
			}
			if _, err := openFileKey(limiter(t), d, c.g, policy(c.m)); err == nil {
				t.Fatalf("mode %d: flip at byte %d opened", c.m, i)
			}
		}
		t.Logf("mode %d: %d of %d bytes flipped, none opened", c.m, tried, len(enc))
	}
}

func TestAdmissionBeforeWork(t *testing.T) {
	_, h := create(t, Personal, []Factors{{Password: pw(t, "p")}})
	mut := func(f func(*Header)) *Header { d, _ := Decode(h.Encode()); f(d); return d }
	cases := map[string]*Header{
		"memory 4 GiB":                mut(func(d *Header) { d.Slots[0].Argon.MemoryKiB = 4 << 20 }),
		"memory 32 MiB":               mut(func(d *Header) { d.Slots[0].Argon.MemoryKiB = 32768 }),
		"passes 1000":                 mut(func(d *Header) { d.Slots[0].Argon.Passes = 1000 }),
		"lanes 255":                   mut(func(d *Header) { d.Slots[0].Argon.Lanes = 255 }),
		"revision 0":                  mut(func(d *Header) { d.Revision = 0 }),
		"revision 2 without manifest": mut(func(d *Header) { d.Revision = 2 }),
		"manifest at revision 1":      mut(func(d *Header) { d.PreviousManifest[0] = 1 }),
		"chunk size":                  mut(func(d *Header) { d.ChunkBytes = 4096 }),
		"chunk count above lab cap":   mut(func(d *Header) { d.ChunkCount = MaxChunkCount + 1 }),
		"password policy 0":           mut(func(d *Header) { d.PasswordPolicy = 0 }),
		"password policy 2":           mut(func(d *Header) { d.PasswordPolicy = 2 }),
	}
	for name, d := range cases {
		start := time.Now()
		if _, err := openFileKey(limiter(t), d, Factors{Password: pw(t, "p")}, policy(Personal)); err != ErrAdmission {
			t.Fatalf("%s: %v", name, err)
		}
		if el := time.Since(start); el > 20*time.Millisecond {
			t.Fatalf("%s: work before refusal (%v)", name, el)
		}
	}
	big := ArgonProfile{MemoryKiB: 262144, Passes: 3, Lanes: 4}
	hb := &Header{Mode: Personal, PasswordPolicy: PasswordPolicyID, Revision: 1, ChunkBytes: ChunkBytes,
		Slots: []Slot{{Type: Personal, Argon: big}, {Type: Personal, Argon: big}, {Type: Personal, Argon: big}}}
	if _, err := Admit(hb, policy(Personal)); err != ErrAdmission {
		t.Fatal("aggregate work over ceiling admitted")
	}
	hb.Slots = hb.Slots[:2]
	if c, err := Admit(hb, policy(Personal)); err != nil || c.WorkKiBPasses != 1572864 || c.PeakMemoryKiB != 262144+ArgonReserveMarginKiB {
		t.Fatal("aggregate at ceiling refused", c, err)
	}
	if _, err := openFileKey(nil, h, Factors{Password: pw(t, "p")}, policy(Personal)); err != ErrAdmission {
		t.Fatal("operation without limiter admitted")
	}
	r := recipient(t)
	_, hq := create(t, Quantum, []Factors{{Recipient: r.PublicKey()}})
	dq, _ := Decode(hq.Encode())
	dq.PasswordPolicy = 1
	if _, err := openFileKey(limiter(t), dq, Factors{Private: r}, policy(Quantum)); err != ErrAdmission {
		t.Fatal("QUANTUM with a password policy admitted")
	}
}

func TestCreationCountAdmissionBeforeAllocation(t *testing.T) {
	huge := make([]Factors, 1<<20)
	allocs := testing.AllocsPerRun(20, func() {
		if _, err := NewSealer(limiter(t), CreateParams{Mode: Personal, Revision: 1, Argon: a64}, huge, policy(Personal)); err == nil {
			t.Fatal("million slots admitted")
		}
	})
	if allocs > 3 {
		t.Fatalf("refusal allocated %v times", allocs)
	}
	p := policy(Personal)
	p.MaxSlots = 1
	if _, err := NewSealer(limiter(t), CreateParams{Mode: Personal, Revision: 1, Argon: a64}, []Factors{{Password: pw(t, "a")}, {Password: pw(t, "b")}}, p); err == nil {
		t.Fatal("creation above caller slot limit")
	}
	big := ArgonProfile{MemoryKiB: 262144, Passes: 3, Lanes: 4}
	f := []Factors{{Password: pw(t, "a")}, {Password: pw(t, "b")}, {Password: pw(t, "c")}}
	if _, err := NewSealer(limiter(t), CreateParams{Mode: Personal, Revision: 1, Argon: big}, f, policy(Personal)); err == nil {
		t.Fatal("creation above aggregate work ceiling")
	}
}

func TestSharedLimiterCoversCreationAndOpening(t *testing.T) {
	l, _ := NewLimiter(1, 131072)
	_, h := create(t, Personal, []Factors{{Password: pw(t, "p")}})
	hold, err := l.reserve(Cost{PeakMemoryKiB: 65536 + ArgonReserveMarginKiB})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSealer(l, CreateParams{Mode: Personal, Revision: 1, Argon: a64}, []Factors{{Password: pw(t, "q")}}, policy(Personal)); !errors.Is(err, ErrAdmission) {
		t.Fatal("creation ignored a busy shared limiter", err)
	}
	if _, err := OpenLab(l, h, Factors{Password: pw(t, "p")}, policy(Personal)); !errors.Is(err, ErrAdmission) {
		t.Fatal("opening ignored a busy shared limiter", err)
	}
	hold()
	s, err := NewSealer(l, CreateParams{Mode: Personal, Revision: 1, Argon: a64}, []Factors{{Password: pw(t, "q")}}, policy(Personal))
	if err != nil {
		t.Fatal(err)
	}
	s.Abort()
	if ops, mem := l.InUse(); ops != 0 || mem != 0 {
		t.Fatal("creation leaked its reservation")
	}
	if SharedLimiter() != SharedLimiter() {
		t.Fatal("shared limiter not unique")
	}
}

func TestLimiterConcurrency(t *testing.T) {
	if _, err := NewLimiter(5, 1<<20); err == nil {
		t.Fatal("ceiling exceeded")
	}
	capMem := uint64(2 * (65536 + ArgonReserveMarginKiB))
	l, _ := NewLimiter(2, capMem)
	_, h := create(t, Personal, []Factors{{Password: pw(t, "p")}})
	var ok, refused atomic.Int32
	var wg sync.WaitGroup
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				if ops, mem := l.InUse(); ops > 2 || mem > capMem {
					t.Error("limiter over-reserved")
				}
			}
		}
	}()
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				_, err = openFileKey(l, h, Factors{Password: pw(t, "p")}, policy(Personal))
			} else {
				var s *Sealer
				if s, err = NewSealer(l, CreateParams{Mode: Personal, Revision: 1, Argon: a64}, []Factors{{Password: pw(t, "n")}}, policy(Personal)); err == nil {
					s.Abort()
				}
			}
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrAdmission):
				refused.Add(1)
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(stop)
	if ops, mem := l.InUse(); ops != 0 || mem != 0 {
		t.Fatal("reservation leaked")
	}
	if ok.Load() < 1 || ok.Load()+refused.Load() != 8 {
		t.Fatalf("ok=%d refused=%d", ok.Load(), refused.Load())
	}
	t.Logf("8 concurrent creations/openings: %d admitted, %d refused", ok.Load(), refused.Load())
}

func TestDecodeCanonical(t *testing.T) {
	r := recipient(t)
	_, h := create(t, Quantum, []Factors{{Recipient: r.PublicKey()}})
	enc := h.Encode()
	set := func(i int, v byte) []byte { b := bytes.Clone(enc); b[i] = v; return b }
	for name, b := range map[string][]byte{
		"empty": nil, "truncated": enc[:len(enc)-1], "trailing": append(bytes.Clone(enc), 0),
		"version 3": set(8, 3), "suite": set(9, 2), "mode 0": set(10, 0), "mode 4": set(10, 4),
		"mode says PERSONAL": set(10, 1), "slot type": set(PrefixBytes, 1), "n=0": set(72, 0), "n=2": set(72, 2),
		"oversize": make([]byte, MaxHeaderBytes+1),
	} {
		if _, err := Decode(b); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	d, err := Decode(enc)
	if err != nil || !bytes.Equal(d.Encode(), enc) {
		t.Fatal("canonical round trip")
	}
}

func TestPasswordPolicyVaultPW1(t *testing.T) {
	if _, err := loadRepertoire(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ in, out string }{
		{"correct horse", "correct horse"}, {"café", "café"}, {"a b　c", "a b c"},
		{"ＡＢ", "ＡＢ"}, {"Pass", "Pass"}, {" leading and trailing ", " leading and trailing "},
		{"\U0001F511 key", "\U0001F511 key"}, {"\U00011F00", "\U00011F00"},
	} {
		got, err := PreparePassword([]byte(c.in))
		if err != nil || string(got) != c.out {
			t.Fatalf("%q -> %q %v", c.in, got, err)
		}
	}
	for _, bad := range [][]byte{nil, []byte("a\x00b"), []byte("tab\tx"), []byte("bell\x07"), {0xff}, {0xed, 0xa0, 0x80},
		[]byte("͸"), []byte("\U0001FAE9"), []byte("\U0001CC00"),
		bytes.Repeat([]byte("a"), PasswordMaxBytes+1), bytes.Repeat([]byte("a"), PasswordInputMaxBytes+1)} {
		if _, err := PreparePassword(bad); err != ErrPasswordInput {
			t.Fatalf("%q accepted", bad)
		}
	}
	if InRepertoire(0x1FAE9) || !InRepertoire('a') || !InRepertoire(0x10FFFD) || InRepertoire(0xD800) {
		t.Fatal("repertoire membership")
	}
}

// AM-1 lifecycle: T1 (two seals of the same input differ in FK, archive ID,
// Tcom and content keys), T4 (count bound), plus single-issue and Close.
func TestLifecycleAM1(t *testing.T) {
	seal := func() (*Sealer, []byte, []byte) {
		s, err := NewSealer(limiter(t), CreateParams{Mode: Personal, Revision: 1, ChunkCount: 2, Argon: a64}, []Factors{{Password: pw(t, "same")}}, policy(Personal))
		if err != nil {
			t.Fatal(err)
		}
		c, m, err := s.Schedule().CapsuleKeys()
		if err != nil {
			t.Fatal(err)
		}
		return s, c, m
	}
	s1, c1, m1 := seal()
	s2, c2, m2 := seal()
	if bytes.Equal(s1.fk, s2.fk) || s1.h.ArchiveID == s2.h.ArchiveID || bytes.Equal(c1, c2) || bytes.Equal(m1, m2) ||
		s1.h.Slots[0].Tcom == s2.h.Slots[0].Tcom || bytes.Equal(c1, m1) {
		t.Fatal("T1: two seals share key material")
	}
	if _, _, err := s1.Schedule().CapsuleKeys(); err == nil {
		t.Fatal("sealing keys issued twice")
	}
	h1, err := s1.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.Finish(); err == nil {
		t.Fatal("Finish twice")
	}
	if _, _, err := s1.Schedule().CapsuleKeys(); err == nil {
		t.Fatal("sealing schedule usable after Finish")
	}
	s2.Abort()
	if _, err := s2.Finish(); err == nil {
		t.Fatal("Finish after Abort")
	}
	o, err := OpenLab(limiter(t), h1, Factors{Password: pw(t, "same")}, policy(Personal))
	if err != nil {
		t.Fatal(err)
	}
	oc, om, _ := o.CapsuleKeys()
	oc2, om2, _ := o.CapsuleKeys()
	if !bytes.Equal(oc, c1) || !bytes.Equal(om, m1) || !bytes.Equal(oc, oc2) || !bytes.Equal(om, om2) {
		t.Fatal("opening schedule must re-derive the sealing keys")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(2)
		go func() { defer wg.Done(); o.CapsuleKeys() }()
		go func() { defer wg.Done(); o.Close() }()
	}
	wg.Wait()
	if c, _, err := o.CapsuleKeys(); err == nil || c != nil {
		t.Fatal("closed opening schedule still derives")
	}
	if _, err := NewSealer(limiter(t), CreateParams{Mode: Personal, Revision: 1, ChunkCount: MaxChunkCount + 1, Argon: a64}, []Factors{{Password: pw(t, "x")}}, policy(Personal)); err == nil {
		t.Fatal("T4: chunk count above bound sealed")
	}
}

// AM-1 T2 (H-1 lifecycle): changing the credentials is a new seal; no key is
// shared with the previous revision (checked by key-schedule values).
func TestLifecycleT2ReSealOnCredentialChange(t *testing.T) {
	k1, h1 := create(t, Personal, []Factors{{Password: pw(t, "one")}})
	s, err := NewSealer(limiter(t), CreateParams{Mode: Personal, Revision: 2, PreviousManifest: h1.HeaderHash(), ChunkCount: 3, Argon: a64},
		[]Factors{{Password: pw(t, "one")}, {Password: pw(t, "two")}}, policy(Personal))
	if err != nil {
		t.Fatal(err)
	}
	k2 := append([]byte(nil), s.fk...)
	c2, m2, _ := s.Schedule().CapsuleKeys()
	h2, _ := s.Finish()
	o1, _ := newSchedule(k1, h1, PurposeOpen)
	c1, m1, _ := o1.CapsuleKeys()
	if bytes.Equal(k1, k2) || bytes.Equal(c1, c2) || bytes.Equal(m1, m2) || h2.Revision != 2 {
		t.Fatal("re-seal reused key material")
	}
	if _, err := open(t, h2, Factors{Password: pw(t, "two")}); err != nil {
		t.Fatal("new slot")
	}
}

func FuzzDecode(f *testing.F) {
	r := recipient(f)
	for _, mode := range []Mode{Personal, Quantum, Fortress} {
		factors := Factors{}
		if mode != Quantum {
			factors.Password = pw(f, "PUBLIC FUZZ PASSWORD")
		}
		if mode != Personal {
			factors.Recipient = r.PublicKey()
		}
		_, h := create(f, mode, []Factors{factors})
		f.Add(h.Encode())
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := Decode(b)
		if err == nil && !bytes.Equal(d.Encode(), b) {
			t.Fatal("non-canonical accept")
		}
	})
}
