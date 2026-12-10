//go:build go1.27

package labarchive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/application"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/seal"
)

// Explicit public-fixture-only desktop harness. No user passwords, keys,
// source paths, archive paths or output names are accepted.
type desktopFixtureRecord struct {
	Tag    string
	Mode   credential.Mode
	Digest string
}

func desktopMaterial(m credential.Mode) material {
	seed := func(label string) string {
		h := sha256.Sum256([]byte(fmt.Sprintf("PUBLIC DEMO ONLY/%d/%s", m, label)))
		return hex.EncodeToString(h[:])
	}
	mat := material{Mode: m, Signer: seed("signer"), OtherSeed: seed("other")}
	if m != credential.Quantum {
		mat.Password = hex.EncodeToString([]byte("PUBLIC DEMO PASSWORD NOT SECRET"))
	}
	if m != credential.Personal {
		mat.Recipient = seed("recipient")
	}
	return mat
}

func TestDesktopFixture(t *testing.T) {
	phase := os.Getenv("VAULT_DESKTOP_PHASE")
	if phase == "" {
		t.Skip("desktop synthetic fixture only")
	}
	if phase != "create" && phase != "reopen" && phase != "inspect" && phase != "recover" && phase != "browse" {
		t.Fatal("invalid fixture phase")
	}
	var m credential.Mode
	switch os.Getenv("VAULT_DESKTOP_MODE") {
	case "PERSONAL":
		m = credential.Personal
	case "QUANTUM":
		m = credential.Quantum
	case "FORTRESS":
		m = credential.Fortress
	default:
		t.Fatal("invalid fixture mode")
	}
	dir := os.Getenv("VAULT_DESKTOP_DIR")
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		t.Fatal("absolute fixture directory required")
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("regular fixture directory required")
	}
	resolved, e := filepath.EvalSymlinks(dir)
	if e != nil || resolved != dir {
		t.Fatal("stable fixture directory required")
	}
	mat := desktopMaterial(m)
	signer := mat.signer(t, mat.Signer)
	ctx, _, cancel := application.LaboratoryControl(context.Background(), func() []string {
		if os.Getenv("VAULT_DESKTOP_CONTROL") == "1" {
			return []string{"--control-stdin"}
		}
		return nil
	}(), os.Stdin)
	defer cancel()
	// fail reports cancellation as cancellation. Prototype.8 reported a
	// cancelled reopen/inspect as "fixture identity or selected mode mismatch"
	// or "authenticated declared mode or archive digest mismatch", i.e. as
	// tampering (NEXUS II check, 7 December 2026). Every failure path that can
	// be reached by cancelling must go through fail.
	//
	// A cancellation is also a CERTAIN outcome when nothing was published and
	// no residue was reported: accounting is then finished clean instead of
	// being retained (which made the demo folder refuse every later reopen
	// with "accounting refused"). guard.finish still re-verifies that the
	// work directory holds only its lock, and the scratch cleanup runs first
	// and clears clean on residue, so any uncertainty is still retained.
	var clean, uncertain bool
	restoreDest := ""
	var restoreParentInfo os.FileInfo
	fail := func(format string, args ...any) {
		t.Helper()
		if ctx.Err() != nil {
			// A cancelled create is conservatively uncertain: its archive may
			// already have been published before the marker was committed.
			if phase == "create" || uncertain {
				t.Fatal("archive operation cancelled or failed; publication or residue may remain; inspect recovery state")
			}
			if restoreDest != "" {
				parentNow, parentErr := stableFixtureDir(filepath.Dir(restoreDest))
				_, destErr := os.Lstat(restoreDest)
				if parentErr != nil || restoreParentInfo == nil || !os.SameFile(parentNow, restoreParentInfo) || !os.IsNotExist(destErr) {
					t.Fatal("archive operation cancelled or failed; publication or residue may remain; inspect recovery state")
				}
				clean = true
			}
			t.Fatal("archive operation cancelled; nothing published")
		}
		t.Fatalf(format, args...)
	}
	if phase == "recover" {
		for _, parent := range []string{dir, filepath.Join(dir, "work")} {
			if _, err := stableFixtureDir(parent); err != nil {
				if parent != dir {
					if _, e := os.Lstat(parent); os.IsNotExist(e) {
						continue
					}
				}
				t.Fatal("recovery directory unavailable")
			}
			entries, err := boundedRecoveryInventory(parent)
			if err != nil {
				t.Fatal("recovery inventory refused")
			}
			for _, entry := range entries {
				fmt.Printf("POTENTIAL RESIDUE (not deleted): %q\n", filepath.Join(parent, entry))
			}
		}
		for _, parent := range []string{dir, filepath.Join(dir, "work")} {
			journalPath := filepath.Join(parent, fixtureJournal)
			if _, e := os.Lstat(journalPath); os.IsNotExist(e) {
				continue
			}
			snap, err := resource.InspectLifecycleJournal(journalPath)
			if err != nil {
				fmt.Printf("ACCOUNTING JOURNAL UNREADABLE OR CHANGING: %q; no changes made\n", journalPath)
				continue
			}
			fmt.Printf("ACCOUNTING JOURNAL PRESENT: pending=%d retained=%d declared_bytes=%d records=%d; advisory only, not reconciled\n", snap.Pending, snap.Retained, snap.DiskBytes, snap.Records)
		}
		fmt.Println("RECOVERY INVENTORY ONLY: no files deleted; active or foreign entries possible")
		return
	}
	archive := filepath.Join(dir, "PUBLIC-DEMO.egv")
	marker := filepath.Join(dir, "PUBLIC-DEMO.json")
	tag := "EVA-GALAXY PUBLIC SYNTHETIC FIXTURE v1"
	hashArchive := func() string {
		digest, e := application.InspectStableFile(ctx, archive, int64(MaxArchiveBytes), func(r io.Reader, n int64) (string, error) {
			h := sha256.New()
			_, err := io.Copy(h, r)
			return hex.EncodeToString(h.Sum(nil)), err
		})
		if e != nil {
			fail("invalid fixture archive")
		}
		return digest
	}
	if phase == "create" {
		entries, e := os.ReadDir(dir)
		if e != nil || len(entries) != 0 {
			t.Fatal("new empty fixture directory required")
		}
		for _, n := range []string{"source", "work"} {
			if e := os.Mkdir(filepath.Join(dir, n), 0700); e != nil {
				t.Fatal(e)
			}
		}
		writeFixtures(t, filepath.Join(dir, "source"), 1<<20)
		guard, e := beginFixtureGuard(filepath.Join(dir, "work"))
		if e != nil {
			t.Fatal("accounting refused; inspect recovery state")
		}
		clean := false
		defer func() {
			if e := guard.finish(clean); e != nil {
				t.Errorf("accounting retained; inspect recovery state: %v", e)
			}
		}()
		result, e := Create(ctx, credential.SharedLimiter(), resource.NewAdmission(resource.Limits{Operations: 1, Bytes: uint64(MaxArchiveBytes)}), CreateRequest{
			Workspace: filepath.Join(dir, "work"), Destination: archive, SourceRoot: filepath.Join(dir, "source"),
			Selected: selected, Budget: budget, Params: credential.CreateParams{Mode: m, Revision: 1, Argon: credential.ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}},
			Slots: []credential.Factors{mat.factors(t, true, false, false)}, Policy: labPolicy(m), Signer: signer,
		})
		if e != nil || !result.Published || len(result.Residue) != 0 {
			fail("fixture creation failed: %v %+v", e, result)
		}
		record, _ := json.Marshal(desktopFixtureRecord{tag, m, hashArchive()})
		out, e := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = out.Write(record)
		ce := out.Close()
		if e != nil || ce != nil {
			t.Fatal("fixture marker write failed")
		}
		clean = true
		fmt.Printf("PUBLIC FIXTURE CREATED: %s (%d bytes)\n", archive, result.Bytes)
		return
	}
	raw, e := application.InspectStableFile(ctx, marker, 4096, func(r io.Reader, n int64) ([]byte, error) { return io.ReadAll(r) })
	var record desktopFixtureRecord
	if e != nil || json.Unmarshal(raw, &record) != nil || record.Tag != tag || record.Mode != m {
		fail("fixture identity or selected mode mismatch")
	}
	type inspectionResult struct {
		Inspection *Inspection
		Bytes      int64
		Digest     string
	}
	pin := signer.Pin()
	verified, e := application.InspectStableFile(ctx, archive, int64(MaxArchiveBytes), func(r io.Reader, n int64) (inspectionResult, error) {
		h := sha256.New()
		v, err := Inspect(ctx, io.TeeReader(r, h), &pin)
		return inspectionResult{v, n, hex.EncodeToString(h.Sum(nil))}, err
	})
	if e != nil || verified.Inspection == nil || verified.Inspection.Core.Mode != m || verified.Digest != record.Digest {
		fail("authenticated declared mode or archive digest mismatch")
	}
	// A restore launched from the browser is bound to the exact previously
	// verified public archive. The existing stable snapshot below rechecks this
	// digest before credential processing or publication. This is a fixture-only
	// UI constraint, not a new archive field or credential policy.
	if expected := os.Getenv("VAULT_DESKTOP_EXPECTED_DIGEST"); expected != "" {
		if phase != "reopen" || expected != verified.Digest {
			fail("previously verified archive digest mismatch; browse again")
		}
	}
	fmt.Printf("AUTHENTICATED DECLARED MODE: %s\n", os.Getenv("VAULT_DESKTOP_MODE"))
	if phase == "inspect" {
		// Report only public, authenticated information. No credentials or restoration.
		report := struct {
			Mode               string `json:"mode"`
			Format             string `json:"format"`
			CoreFormat         int    `json:"core_format"`
			ArchiveBytes       int64  `json:"archive_bytes"`
			SHA256             string `json:"sha256"`
			Slots              int    `json:"slots"`
			Chunks             uint32 `json:"chunks"`
			CredentialValidity string `json:"credential_validity"`
			Restorability      string `json:"restorability"`
		}{os.Getenv("VAULT_DESKTOP_MODE"), Magic, int(credential.FormatVersion), verified.Bytes, verified.Digest, len(verified.Inspection.Core.Slots), verified.Inspection.Core.ChunkCount, "not_checked", "not_established"}
		b, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("PUBLIC INSPECTION: %s\n", b)
		return
	}
	if phase == "browse" {
		// Re-read the same complete signed byte sequence, using the credential
		// core verified above. Reject even if a different valid capsule appears.
		sched, err := credential.OpenLab(credential.SharedLimiter(), verified.Inspection.Core, mat.factors(t, false, false, false), labPolicy(m))
		if err != nil {
			t.Fatal("fixture credentials rejected")
		}
		defer sched.Close()
		dk, mk, err := sched.CapsuleKeys()
		if err != nil {
			t.Fatal("fixture keys unavailable")
		}
		defer clear(dk)
		defer clear(mk)
		entries, err := application.InspectStableFile(ctx, archive, int64(MaxArchiveBytes), func(r io.Reader, n int64) ([]nexus.PlannedEntry, error) {
			h := sha256.New()
			stream := io.TeeReader(r, h)
			ins := verified.Inspection
			if n != verified.Bytes || ins.CapsuleOffset+ins.CapsuleLen+trailerBytes != n {
				return nil, ErrPublic
			}
			if _, err := io.CopyN(io.Discard, stream, ins.CapsuleOffset); err != nil {
				return nil, err
			}
			capsule := &io.LimitedReader{R: stream, N: ins.CapsuleLen}
			plan, err := seal.BrowsePublicFixtureCapsule(ctx, capsule, dk, mk, &pin, budget)
			if err != nil || capsule.N != 0 {
				return nil, errors.New("fixture content verification failed")
			}
			if _, err := io.Copy(io.Discard, stream); err != nil || hex.EncodeToString(h.Sum(nil)) != verified.Digest {
				return nil, ErrPublic
			}
			return plan, nil
		})
		if err != nil {
			t.Fatal("authenticated fixture browse rejected")
		}
		type row struct {
			Path      string `json:"path"`
			Directory bool   `json:"directory"`
			Bytes     uint64 `json:"bytes"`
		}
		rows := make([]row, 0, len(entries))
		for _, e := range entries {
			rows = append(rows, row{e.Path, e.Directory, e.Bytes})
		}
		report := struct {
			Mode    string `json:"mode"`
			SHA256  string `json:"sha256"`
			Entries []row  `json:"entries"`
		}{os.Getenv("VAULT_DESKTOP_MODE"), verified.Digest, rows}
		b, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("PUBLIC CONTENT VERIFIED: %s\n", b)
		return
	}
	// Do not reserve or stage when a destination already exists. The optional
	// external destination is a fresh, stable directory made by the desktop.
	parent := dir
	if out := os.Getenv("VAULT_DESKTOP_OUTPUT"); out != "" {
		parent = out
	}
	restoreParentInfo, e = stableFixtureDir(parent)
	if e != nil {
		t.Fatal("invalid restore parent")
	}
	if _, e := os.Lstat(filepath.Join(parent, "restored-public")); !os.IsNotExist(e) {
		t.Fatal("restore destination already exists or unavailable")
	}
	guard, e := beginFixtureGuard(filepath.Join(dir, "work"))
	if e != nil {
		t.Fatal("accounting refused; inspect recovery state")
	}
	restoreDest = filepath.Join(parent, "restored-public")
	defer func() {
		if e := guard.finish(clean); e != nil {
			t.Errorf("accounting retained; inspect recovery state: %v", e)
		}
	}()
	session, e := startScratch(filepath.Join(dir, "work"))
	if session != nil {
		defer func() {
			if left := session.cleanup(); len(left) != 0 {
				clean = false
				t.Errorf("snapshot residue retained: %q", left)
			}
		}()
	}
	if e != nil {
		uncertain = true
		fail("snapshot scratch refused")
	}
	snapshot, e := snapshotFixture(ctx, archive, session, verified.Digest)
	if e != nil {
		fail("ciphertext snapshot rejected")
	}
	// Compare to an independently regenerated public fixture, not user data.
	expected := t.TempDir()
	writeFixtures(t, expected, 1<<20)
	pub, e := Open(ctx, credential.SharedLimiter(), OpenRequest{Archive: snapshot, Pin: signer.Pin(), Factors: mat.factors(t, false, false, false),
		Policy: labPolicy(m), Budget: budget, Parent: parent, Name: "restored-public"})
	if pub.Published || pub.Residue != "" {
		uncertain = true // something may be visible or retained: never auto-clean
	}
	if e != nil || !pub.Published || pub.Residue != "" {
		fail("fixture restoration failed: %v %+v", e, pub)
	}
	if !reflect.DeepEqual(treeDigest(t, expected), treeDigest(t, filepath.Join(parent, "restored-public"))) {
		fail("restored fixture differs")
	}
	clean = true
	fmt.Printf("RESTORE DESTINATION: %s\n", filepath.Join(parent, "restored-public"))
	fmt.Println("PUBLIC FIXTURE REOPENED: all restored file SHA-256 digests match")
}
