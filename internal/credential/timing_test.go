//go:build go1.27

package credential

import (
	"bufio"
	"crypto/hpke"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// AC-7 laboratory timing harness. Enabled only with VAULT_TIMING_OUT. Writes
// raw observations "mode,level,class,nanoseconds" for analysis by
// tools/timing_analysis.py. Container measurements are NOT physical-target
// qualification.
//
// Classes (all but "valid" return ErrCredential):
//   valid          correct credential, honest Core
//   wrong          wrong credential (slot commitment mismatch)
//   unwrap_fail    correct credential, slot commitment matches, wrapped bytes altered (hostile Core)
//   commit_fail    correct credential, Tcom matches, unwrap succeeds, Commit fails (ChunkCount altered)
//   malformed_enc  (QUANTUM, FORTRESS) explicit decapsulation failure (fail-closed path)
// Levels: "full" = whole openFileKey call; "tail" = finishSlot only, with the
// factor keys precomputed (isolates the credential-dependent branch).

type timingClass struct {
	name    string
	h       *Header
	f       Factors
	pwKey   []byte
	qKey    []byte
	quantOK bool
}

func envInt(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return d
}

func factorKeys(t *testing.T, h *Header, f Factors) ([]byte, []byte, bool) {
	s := &h.Slots[0]
	var pwKey, e []byte
	if len(f.Password) != 0 {
		pwKey = argonKey(f.Password, s)
	}
	ok := true
	if f.Private != nil {
		_, kdf, aead := suite()
		ok = false
		if r, err := hpke.NewRecipient(s.Enc, f.Private, kdf, aead, sliceOf(h.slotInfo(0))); err == nil {
			if q, err := r.Export(exportContext, 32); err == nil {
				e, ok = q, true
			}
		}
		if !ok {
			e = make([]byte, 32)
		}
	}
	return pwKey, e, ok
}

func buildClasses(t *testing.T, m Mode) []timingClass {
	r, rw := recipient(t), recipient(t)
	var good, bad Factors
	switch m {
	case Personal:
		good, bad = Factors{Password: pw(t, "timing pw")}, Factors{Password: pw(t, "timing pW")}
	case Quantum:
		good, bad = Factors{Private: r}, Factors{Private: rw}
	case Fortress:
		good, bad = Factors{Password: pw(t, "timing pw"), Private: r}, Factors{Password: pw(t, "timing pW"), Private: r}
	}
	create := good
	if create.Private != nil {
		create.Private, create.Recipient = nil, r.PublicKey()
	}
	_, h := func() ([]byte, *Header) {
		k, h, err := newLabForTest(limiter(t), CreateParams{Mode: m, Revision: 1, ChunkCount: 1, Argon: a64}, []Factors{create}, policy(m))
		if err != nil {
			t.Fatal(err)
		}
		return k, h
	}()
	unwrap, _ := Decode(h.Encode())
	unwrap.Slots[0].Wrapped[20] ^= 1
	commit, _ := Decode(h.Encode())
	commit.ChunkCount++ // changes contentCtx and CoreFull only: Tcom and unwrap still succeed
	cl := []timingClass{{name: "valid", h: h, f: good}, {name: "wrong", h: h, f: bad},
		{name: "unwrap_fail", h: unwrap, f: good}, {name: "commit_fail", h: commit, f: good}}
	if m != Personal {
		var pass []byte
		if m == Fortress {
			pass = pw(t, "timing pw")
		}
		hm, _ := malformedEncHeader(t, m, pass)
		f := Factors{Private: r, Password: pass}
		cl = append(cl, timingClass{name: "malformed_enc", h: hm, f: f})
	}
	for i := range cl {
		cl[i].pwKey, cl[i].qKey, cl[i].quantOK = factorKeys(t, cl[i].h, cl[i].f)
	}
	return cl
}

func TestTimingAC7(t *testing.T) {
	out := os.Getenv("VAULT_TIMING_OUT")
	if out == "" {
		t.Skip("set VAULT_TIMING_OUT to run the AC-7 laboratory timing harness")
	}
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	fmt.Fprintf(w, "# go=%s GOMAXPROCS=%d NumCPU=%d GOARCH=%s started=%s\n", runtime.Version(), runtime.GOMAXPROCS(0), runtime.NumCPU(), runtime.GOARCH, time.Now().UTC().Format(time.RFC3339))
	if os.Getenv("VAULT_TIMING_EQUALISE") == "1" {
		equaliseClassC = true
		defer func() { equaliseClassC = false }()
		fmt.Fprintln(w, "# equaliseClassC=true (laboratory option ii, extended to Commit)")
	}
	// malformed_enc measures the runtime fail-closed path, which the public
	// small-order check (class P) now precedes; bypass that check here.
	skipEncapsulationCheck = true
	defer func() { skipEncapsulationCheck = false }()
	rng := rand.New(rand.NewPCG(1, 2))
	lim, _ := NewLimiter(1, 1<<20)
	modes := strings.Split(envStr("VAULT_TIMING_MODES", "2,1,3"), ",")
	for _, ms := range modes {
		mi, _ := strconv.Atoi(ms)
		m := Mode(mi)
		cl := buildClasses(t, m)
		// sanity: outcomes are as labelled
		for _, c := range cl {
			_, err := openFileKey(lim, c.h, c.f, policy(m))
			if (c.name == "valid") != (err == nil) || (c.name != "valid" && err != ErrCredential) {
				t.Fatalf("mode %d class %s: unexpected outcome %v", m, c.name, err)
			}
		}
		tailN := envInt("VAULT_TIMING_TAIL_N", 100000)
		fullN := envInt("VAULT_TIMING_FULL_N", 1000)
		levels := strings.Split(envStr("VAULT_TIMING_LEVELS", "tail,full"), ",")
		if m == Quantum {
			fullN = envInt("VAULT_TIMING_QUANTUM_N", 10000)
		}
		for _, level := range levels {
			n := tailN
			if level == "full" {
				n = fullN
			}
			order := make([]int, 0, n*len(cl))
			for i := 0; i < n; i++ {
				for j := range cl {
					order = append(order, j)
				}
			}
			rng.Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] })
			// warm-up
			for j := range cl {
				finishSlot(cl[j].h, 0, cl[j].pwKey, cl[j].qKey, cl[j].quantOK, nil)
			}
			for _, j := range order {
				c := &cl[j]
				var dt time.Duration
				if level == "tail" {
					start := time.Now()
					finishSlot(c.h, 0, c.pwKey, c.qKey, c.quantOK, nil)
					dt = time.Since(start)
				} else {
					start := time.Now()
					openFileKey(lim, c.h, c.f, policy(m))
					dt = time.Since(start)
				}
				fmt.Fprintf(w, "%d,%s,%s,%d\n", m, level, c.name, dt.Nanoseconds())
			}
			t.Logf("mode %d level %s: %d observations per class, %d classes", m, level, n, len(cl))
		}
	}
	// Public admission refusal (credential-free), for contrast.
	_, h := create(t, Personal, []Factors{{Password: pw(t, "p")}})
	hostile, _ := Decode(h.Encode())
	hostile.Slots[0].Argon.MemoryKiB = 4 << 20
	for i := 0; i < envInt("VAULT_TIMING_TAIL_N", 100000)/10; i++ {
		start := time.Now()
		openFileKey(lim, hostile, Factors{Password: pw(t, "p")}, policy(Personal))
		fmt.Fprintf(w, "1,full,admission_refused,%d\n", time.Since(start).Nanoseconds())
	}
}

func envStr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// TestArgonPeakMemory measures real peak resident memory of one Argon2id
// derivation per admitted profile in a fresh child process, versus the
// limiter's reservation (A5: reserved versus actual memory).
func TestArgonPeakMemory(t *testing.T) {
	if mem := os.Getenv("VAULT_ARGON_CHILD"); mem != "" {
		kib, _ := strconv.Atoi(mem)
		before := vmHWM()
		s := &Slot{Argon: ArgonProfile{MemoryKiB: uint32(kib), Passes: 3, Lanes: 4}}
		start := time.Now()
		argonKey([]byte("measurement"), s)
		fmt.Printf("ARGON kib=%d hwm_before_kib=%d hwm_after_kib=%d seconds=%.3f\n", kib, before, vmHWM(), time.Since(start).Seconds())
		os.Exit(0)
	}
	if os.Getenv("VAULT_TIMING_OUT") == "" {
		t.Skip("measurement only")
	}
	for _, kib := range argonMemoryKiB {
		cmd := exec.Command(os.Args[0], "-test.run=^TestArgonPeakMemory$")
		cmd.Env = append(os.Environ(), "VAULT_ARGON_CHILD="+strconv.Itoa(int(kib)))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		t.Log(strings.TrimSpace(strings.Split(string(out), "\n")[0]))
	}
}

func vmHWM() int {
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmHWM:") {
			v, _ := strconv.Atoi(strings.Fields(l)[1])
			return v
		}
	}
	return -1
}
