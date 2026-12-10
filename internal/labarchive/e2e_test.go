//go:build go1.27

package labarchive

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// This file is an isolated TEST-BINARY protocol with public synthetic
// fixtures, not an application credential route. Every phase runs in its own
// process: the creating process exits before a new process reopens.

const (
	exitOK     = iota
	exitPublic = 10 + iota
	exitAdmission
	exitCredential
	exitRestore
	exitCreate
	exitOther
)

var budget = nexus.RestoreBudget{Entries: 64, TotalBytes: 48 << 20, FileBytes: 48 << 20}

func labPolicy(m credential.Mode) credential.Policy {
	return credential.Policy{ExpectedMode: m, MaxSlots: credential.MaxSlots, MaxMemoryKiB: 262144, MaxWorkKiBPasses: credential.MaxOperationWorkKiBPasses}
}

type material struct {
	Mode      credential.Mode
	Password  string // raw bytes (hex), deliberately NFD + no-break space
	Recipient string // X-Wing seed (hex), test-only
	Signer    string // ML-DSA seed (hex), test-only
	OtherSeed string
}

func writeFixtures(t *testing.T, root string, big int) {
	files := map[string][]byte{
		"readme.txt":           []byte("EVA-GALAXY VAULT public synthetic fixture\n"),
		"folder/pattern.bin":   bytes.Repeat([]byte{0, 1, 2, 3, 251, 252, 253, 254}, 32768),
		"folder/sub/empty.txt": nil,
		"folder/sub/note.txt":  []byte("public text\n"),
		"data.bin": func() []byte {
			b := make([]byte, big)
			for i := range b {
				b[i] = byte(i * 7 % 256)
			}
			return b
		}(),
	}
	for name, data := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

var selected = []nexus.Entry{{Path: "readme.txt"}, {Path: "folder", Directory: true}, {Path: "data.bin"}}

func treeDigest(t *testing.T, root string) map[string]string {
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			out[filepath.ToSlash(rel)+"/"] = "dir"
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		out[filepath.ToSlash(rel)] = hex.EncodeToString(h[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newMaterial(m credential.Mode) material {
	seed := func() string { b := make([]byte, 32); rand.Read(b); return hex.EncodeToString(b) }
	mat := material{Mode: m, Signer: seed(), OtherSeed: seed()}
	if m != credential.Quantum {
		mat.Password = hex.EncodeToString([]byte("Café laboratory passphrase"))
	}
	if m != credential.Personal {
		mat.Recipient = seed()
	}
	return mat
}

func (mat material) factors(t testing.TB, create bool, wrongPassword, wrongRecipient bool) credential.Factors {
	var f credential.Factors
	if mat.Password != "" {
		raw, _ := hex.DecodeString(mat.Password)
		if wrongPassword {
			raw = append(raw, '!')
		}
		p, err := credential.PreparePassword(raw)
		if err != nil {
			t.Fatal(err)
		}
		f.Password = p
	}
	if mat.Recipient != "" {
		s := mat.Recipient
		if wrongRecipient {
			s = mat.OtherSeed
		}
		seed, _ := hex.DecodeString(s)
		k, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		if create {
			f.Recipient = k.PublicKey()
		} else {
			f.Private = k
		}
	}
	return f
}

func (mat material) signer(t testing.TB, seedHex string) *Signer {
	seed, _ := hex.DecodeString(seedHex)
	s, err := NewSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ---- child process -------------------------------------------------------------

func TestE2EChild(t *testing.T) {
	phase := os.Getenv("VAULT_E2E_PHASE")
	if phase == "" {
		t.Skip("child phase only")
	}
	dir := os.Getenv("VAULT_E2E_DIR")
	var mat material
	b, err := os.ReadFile(filepath.Join(dir, "test-only-material.json"))
	if err != nil || json.Unmarshal(b, &mat) != nil {
		os.Exit(exitOther)
	}
	ctx := context.Background()
	lim := credential.SharedLimiter()
	switch phase {
	case "create":
		pool := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(MaxArchiveBytes)})
		res, err := Create(ctx, lim, pool, CreateRequest{
			Workspace: filepath.Join(dir, "work"), Destination: filepath.Join(dir, "archive.egv"),
			SourceRoot: filepath.Join(dir, "source"), Selected: selected, Budget: budget,
			Params: credential.CreateParams{Mode: mat.Mode, Revision: 1, Argon: credential.ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}},
			Slots:  []credential.Factors{mat.factors(t, true, false, false)}, Policy: labPolicy(mat.Mode), Signer: mat.signer(t, mat.Signer),
		})
		j, _ := json.Marshal(res)
		fmt.Println("CREATE", string(j))
		if err != nil {
			os.Exit(exitCreate)
		}
	case "open", "open-wrong-password", "open-wrong-recipient", "open-wrong-pin":
		pinSigner := mat.Signer
		if phase == "open-wrong-pin" {
			pinSigner = mat.OtherSeed
		}
		archive := os.Getenv("VAULT_E2E_ARCHIVE")
		pub, err := Open(ctx, lim, OpenRequest{
			Archive: archive, Pin: mat.signer(t, pinSigner).Pin(),
			Factors: mat.factors(t, false, phase == "open-wrong-password", phase == "open-wrong-recipient"),
			Policy:  labPolicy(mat.Mode), Budget: budget, Parent: dir, Name: os.Getenv("VAULT_E2E_NAME"),
		})
		j, _ := json.Marshal(pub)
		fmt.Println("OPEN", string(j))
		switch {
		case err == nil:
		case errors.Is(err, ErrPublic):
			os.Exit(exitPublic)
		case errors.Is(err, credential.ErrAdmission):
			os.Exit(exitAdmission)
		case errors.Is(err, credential.ErrCredential):
			os.Exit(exitCredential)
		case errors.Is(err, ErrRestore):
			os.Exit(exitRestore)
		default:
			os.Exit(exitOther)
		}
	}
	os.Exit(exitOK)
}

func runChild(t *testing.T, dir, phase string, env ...string) (int, string, time.Duration) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestE2EChild$")
	cmd.Env = append(append(os.Environ(), "VAULT_E2E_PHASE="+phase, "VAULT_E2E_DIR="+dir), env...)
	start := time.Now()
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out), time.Since(start)
}

func residueIn(t *testing.T, dir string) []string {
	var r []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		r = append(r, e.Name())
	}
	return r
}

// ---- parent: full persistent round trip ------------------------------------------

func TestE2EPersistentArchiveAllModes(t *testing.T) {
	if os.Getenv("VAULT_E2E_PHASE") != "" {
		t.Skip()
	}
	for _, m := range []credential.Mode{credential.Personal, credential.Quantum, credential.Fortress} {
		t.Run(fmt.Sprint("mode", m), func(t *testing.T) {
			dir := t.TempDir()
			for _, d := range []string{"source", "work"} {
				os.MkdirAll(filepath.Join(dir, d), 0o700)
			}
			writeFixtures(t, filepath.Join(dir, "source"), 3<<20)
			mat := newMaterial(m)
			j, _ := json.Marshal(mat)
			os.WriteFile(filepath.Join(dir, "test-only-material.json"), j, 0o600)
			defer os.Remove(filepath.Join(dir, "test-only-material.json"))

			code, out, dt := runChild(t, dir, "create")
			if code != exitOK {
				t.Fatalf("create: exit %d\n%s", code, out)
			}
			t.Logf("process 1 created archive and exited (%v)", dt.Round(time.Millisecond))
			if left := residueIn(t, filepath.Join(dir, "work")); len(left) != 0 {
				t.Fatalf("scratch residue after successful create: %v", left)
			}
			archive := filepath.Join(dir, "archive.egv")
			st, err := os.Stat(archive)
			if err != nil {
				t.Fatal(err)
			}
			want := treeDigest(t, filepath.Join(dir, "source"))

			code, out, dt = runChild(t, dir, "open", "VAULT_E2E_ARCHIVE="+archive, "VAULT_E2E_NAME=restored")
			if code != exitOK {
				t.Fatalf("open: exit %d\n%s", code, out)
			}
			got := treeDigest(t, filepath.Join(dir, "restored"))
			if fmt.Sprint(sorted(got)) != fmt.Sprint(sorted(want)) {
				t.Fatalf("restored tree differs\nwant %v\ngot  %v", want, got)
			}
			t.Logf("process 2 reopened and restored %d entries, all SHA-256 equal (%v); archive %d bytes", len(got), dt.Round(time.Millisecond), st.Size())

			// Negative phases: nothing may be published.
			neg := []struct {
				phase string
				want  int
			}{{"open-wrong-pin", exitPublic}}
			if m != credential.Quantum {
				neg = append(neg, struct {
					phase string
					want  int
				}{"open-wrong-password", exitCredential})
			}
			if m != credential.Personal {
				neg = append(neg, struct {
					phase string
					want  int
				}{"open-wrong-recipient", exitCredential})
			}
			for _, n := range neg {
				name := "restored-" + n.phase
				code, out, _ := runChild(t, dir, n.phase, "VAULT_E2E_ARCHIVE="+archive, "VAULT_E2E_NAME="+name)
				if code != n.want {
					t.Fatalf("%s: exit %d want %d\n%s", n.phase, code, n.want, out)
				}
				if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
					t.Fatalf("%s: output published", n.phase)
				}
			}
			// Tampered copies: core, capsule, signature, truncation, trailing.
			orig, _ := os.ReadFile(archive)
			coreLen := int(orig[8])<<24 | int(orig[9])<<16 | int(orig[10])<<8 | int(orig[11])
			mut := map[string][]byte{
				"core-flip":      flip(orig, 12+40),
				"capsule-flip":   flip(orig, 12+coreLen+8+len(orig)/3),
				"signature-flip": flip(orig, len(orig)-10),
				"truncated":      orig[:len(orig)-1],
				"trailing":       append(bytes.Clone(orig), 0),
			}
			for name, b := range mut {
				p := filepath.Join(dir, "tampered-"+name+".egv")
				os.WriteFile(p, b, 0o600)
				code, out, _ := runChild(t, dir, "open", "VAULT_E2E_ARCHIVE="+p, "VAULT_E2E_NAME=restored-"+name)
				if code != exitPublic {
					t.Fatalf("%s: exit %d want public rejection\n%s", name, code, out)
				}
				if _, err := os.Stat(filepath.Join(dir, "restored-"+name)); !os.IsNotExist(err) {
					t.Fatalf("%s: output published", name)
				}
			}
			// Exclusive publication: restoring onto an existing name is refused.
			code, _, _ = runChild(t, dir, "open", "VAULT_E2E_ARCHIVE="+archive, "VAULT_E2E_NAME=restored")
			if code == exitOK {
				t.Fatal("restore replaced an existing directory")
			}
			if again := treeDigest(t, filepath.Join(dir, "restored")); fmt.Sprint(sorted(again)) != fmt.Sprint(sorted(want)) {
				t.Fatal("existing restored tree modified")
			}
			// Exclusive creation: an existing destination is never replaced.
			code, _, _ = runChild(t, dir, "create")
			if code != exitCreate {
				t.Fatal("create replaced an existing archive")
			}
			if b, _ := os.ReadFile(archive); !bytes.Equal(b, orig) {
				t.Fatal("existing archive modified")
			}
			if left := residueIn(t, filepath.Join(dir, "work")); len(left) != 0 {
				t.Fatalf("scratch residue after refused create: %v", left)
			}
			if p := os.Getenv("VAULT_E2E_KEEP"); p != "" {
				dst := filepath.Join(p, fmt.Sprint("mode", m))
				os.MkdirAll(dst, 0o700)
				copyFile(archive, filepath.Join(dst, "archive.egv"))
				j, _ := json.MarshalIndent(map[string]any{"material": mat, "tree": want}, "", " ")
				os.WriteFile(filepath.Join(dst, "fixture.json"), j, 0o600)
			}
		})
	}
}

func flip(b []byte, i int) []byte { c := bytes.Clone(b); c[i] ^= 1; return c }

func sorted(m map[string]string) []string {
	var s []string
	for k, v := range m {
		s = append(s, k+"="+v)
	}
	sort.Strings(s)
	return s
}

func copyFile(src, dst string) {
	b, _ := os.ReadFile(src)
	os.WriteFile(dst, b, 0o600)
}

// ---- interruption and cleanup ---------------------------------------------------

func TestInterruptedCreateAndRestore(t *testing.T) {
	if os.Getenv("VAULT_E2E_PHASE") != "" {
		t.Skip()
	}
	dir := t.TempDir()
	for _, d := range []string{"source", "work", "out"} {
		os.MkdirAll(filepath.Join(dir, d), 0o700)
	}
	writeFixtures(t, filepath.Join(dir, "source"), 40<<20)
	mat := newMaterial(credential.Personal)
	lim, _ := credential.NewLimiter(1, 1<<20)
	pool := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(MaxArchiveBytes)})
	req := CreateRequest{Workspace: filepath.Join(dir, "work"), SourceRoot: filepath.Join(dir, "source"), Selected: selected, Budget: budget,
		Params: credential.CreateParams{Mode: credential.Personal, Revision: 1, Argon: credential.ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}},
		Slots:  []credential.Factors{mat.factors(t, true, false, false)}, Policy: labPolicy(credential.Personal), Signer: mat.signer(t, mat.Signer)}

	// Cancellation at several points during creation.
	for _, after := range []time.Duration{0, 50 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond} {
		ctx, cancel := context.WithCancel(context.Background())
		req.Destination = filepath.Join(dir, "out", fmt.Sprintf("cancel-%d.egv", after/time.Millisecond))
		go func() { time.Sleep(after); cancel() }()
		res, err := Create(ctx, lim, pool, req)
		cancel()
		if err == nil {
			// finished before the cancel landed: must be complete and valid
			if _, e := inspectFile(req.Destination, mat.signer(t, mat.Signer).Pin()); e != nil {
				t.Fatal("published archive invalid")
			}
			t.Logf("cancel after %v: completed before cancellation; archive valid", after)
		} else {
			if !errors.Is(err, ErrCancelled) {
				t.Fatalf("cancellation misreported as %v", err)
			}
			if _, e := os.Stat(req.Destination); !os.IsNotExist(e) {
				t.Fatalf("cancel after %v: partial archive published", after)
			}
			t.Logf("cancel after %v: refused, not published, residue %v", after, res.Residue)
		}
		if len(res.Residue) != 0 {
			t.Fatalf("residue reported: %v", res.Residue)
		}
		if left := residueIn(t, filepath.Join(dir, "work")); len(left) != 0 {
			t.Fatalf("scratch left after cancellation: %v", left)
		}
		if ops, mem := lim.InUse(); ops != 0 || mem != 0 {
			t.Fatal("limiter reservation leaked by cancelled create")
		}
	}
	// A complete archive for restore interruption.
	req.Destination = filepath.Join(dir, "out", "full.egv")
	if _, err := Create(context.Background(), lim, pool, req); err != nil {
		t.Fatal(err)
	}
	for _, after := range []time.Duration{0, 100 * time.Millisecond, 300 * time.Millisecond} {
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(after); cancel() }()
		name := fmt.Sprintf("restore-cancel-%d", after/time.Millisecond)
		pub, err := Open(ctx, lim, OpenRequest{Archive: req.Destination, Pin: mat.signer(t, mat.Signer).Pin(), Factors: mat.factors(t, false, false, false),
			Policy: labPolicy(credential.Personal), Budget: budget, Parent: filepath.Join(dir, "out"), Name: name})
		cancel()
		if err == nil {
			t.Logf("restore cancel after %v: completed first", after)
			continue
		}
		if pub.Published {
			t.Fatal("published despite error")
		}
		if !errors.Is(err, ErrCancelled) {
			t.Fatalf("cancellation misreported as %v", err)
		}
		if _, e := os.Stat(filepath.Join(dir, "out", name)); !os.IsNotExist(e) {
			t.Fatalf("restore cancel after %v: partial tree published", after)
		}
		t.Logf("restore cancel after %v: %v; not published; residue %q", after, err, pub.Residue)
	}
	if ops, mem := lim.InUse(); ops != 0 || mem != 0 {
		t.Fatal("limiter reservation leaked by restore")
	}
	var stray []string
	for _, n := range residueIn(t, filepath.Join(dir, "out")) {
		if !strings.HasSuffix(n, ".egv") && !strings.HasPrefix(n, "restore-cancel-") {
			stray = append(stray, n)
		}
	}
	if len(stray) != 0 {
		t.Fatalf("unreported staging residue in output directory: %v", stray)
	}
}

func inspectFile(path string, pin [32]byte) (*Inspection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Inspect(context.Background(), f, &pin)
}

// Crash (SIGKILL) of the creating process: the destination is either absent or
// a complete valid archive; leftovers are listed, never silently removed.
func TestKilledCreateLeavesNoPartialArchive(t *testing.T) {
	if os.Getenv("VAULT_E2E_PHASE") != "" {
		t.Skip()
	}
	results := map[string]int{}
	for _, delay := range []time.Duration{20, 80, 150, 300, 600} {
		dir := t.TempDir()
		for _, d := range []string{"source", "work"} {
			os.MkdirAll(filepath.Join(dir, d), 0o700)
		}
		writeFixtures(t, filepath.Join(dir, "source"), 40<<20)
		mat := newMaterial(credential.Personal)
		j, _ := json.Marshal(mat)
		os.WriteFile(filepath.Join(dir, "test-only-material.json"), j, 0o600)
		cmd := exec.Command(os.Args[0], "-test.run=^TestE2EChild$")
		cmd.Env = append(os.Environ(), "VAULT_E2E_PHASE=create", "VAULT_E2E_DIR="+dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(delay * time.Millisecond)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		archive := filepath.Join(dir, "archive.egv")
		_, statErr := os.Stat(archive)
		state := "absent"
		if statErr == nil {
			if _, err := inspectFile(archive, mat.signer(t, mat.Signer).Pin()); err != nil {
				t.Fatalf("killed at %vms: PARTIAL archive published", delay)
			}
			state = "complete-valid"
		}
		left := append(residueIn(t, filepath.Join(dir, "work")), filterResidue(residueIn(t, dir))...)
		results[state]++
		t.Logf("SIGKILL after %v ms: destination %s; crash leftovers (reported, not removed): %v", int(delay), state, left)
	}
	t.Logf("summary: %v", results)
}

func filterResidue(names []string) (out []string) {
	for _, n := range names {
		switch n {
		case "source", "work", "archive.egv", "test-only-material.json":
		default:
			out = append(out, n)
		}
	}
	return out
}

var _ = io.EOF
