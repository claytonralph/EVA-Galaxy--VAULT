//go:build go1.27 && nx2portable && finalis_lab && (linux || windows || darwin)

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/research/monolith"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
)

// Full application reconciliation with a genuine signed archive and independent
// randomly generated identities. The fault is injected after the actual rename
// and before clearing accounting; separate NX2 tests terminate a real process.
func TestGuardianExchangeReconcile(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	makeIdentity := func(name string) (privateRequest, identityInfo) {
		var secret [32]byte
		if _, e := rand.Read(secret[:]); e != nil {
			t.Fatal(e)
		}
		q := privateRequest{IdentityFile: filepath.Join(parent, name+".egvi"), Unlock: hex.EncodeToString(secret[:]), ContactFile: filepath.Join(parent, name+".egvc")}
		i, e := createIdentity(&q)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = exportContact(&q); e != nil {
			t.Fatal(e)
		}
		return q, i
	}
	alice, a := makeIdentity("alice")
	bob, b := makeIdentity("bob")
	eve, _ := makeIdentity("eve")
	sample, e := filepath.Abs("PublicSamples/LICENSE")
	if e != nil {
		t.Fatal(e)
	}
	original, e := os.ReadFile(sample)
	if e != nil {
		t.Fatal(e)
	}
	var secret [32]byte
	if _, e = rand.Read(secret[:]); e != nil {
		t.Fatal(e)
	}
	password := hex.EncodeToString(secret[:])
	createReq := alice
	createReq.Password = password
	createReq.ContactFile = bob.ContactFile
	cfg := config{mode: "FORTRESS", privateLab: true, publicImport: true, spin: a.SenderPin, rpin: b.RecipientPin, private: &createReq}
	cr, e := exchangeCreate(ctx, parent, cfg, []string{sample})
	if e != nil {
		t.Fatal(e)
	}
	archive := filepath.Join(cr.Workspace, cr.ArchiveFile)
	// A second archive of the same logical tree and same sender/recipient has a
	// distinct signed binding and must not reconcile the first transaction.
	cr2, e := exchangeCreate(ctx, parent, cfg, []string{sample})
	if e != nil {
		t.Fatal(e)
	}
	q := bob
	q.ContactFile = alice.ContactFile
	q.ArchiveFile = archive
	q.Password = password
	cfg = config{mode: "FORTRESS", privateLab: true, publicImport: true, spin: a.SenderPin, private: &q, ownerConfirmed: true}
	raw, e := os.ReadFile(archive)
	if e != nil {
		t.Fatal(e)
	}
	card, _, e := readContact(alice.ContactFile)
	if e != nil {
		t.Fatal(e)
	}
	ins, e := nx.Inspect(ctx, bytes.NewReader(raw), uint64(len(raw)), card.Sender)
	if e != nil {
		t.Fatal(e)
	}
	binding, e := nx.GuardianArchiveBinding(ins)
	if e != nil {
		t.Fatal(e)
	}
	_, k, _, e := loadIdentity(&q)
	if e != nil {
		t.Fatal(e)
	}
	p, e := exchangePassword(&q, credential.Fortress)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(p)
	keys, e := nx.OpenKeys(credential.SharedLimiter(), ins, credential.Factors{Password: p, Private: k}, policy(credential.Fortress))
	if e != nil {
		t.Fatal(e)
	}
	defer keys.Clear()
	workspace, e := os.MkdirTemp(parent, "VAULT-FINALIS-LAB-RESTORE-")
	if e != nil {
		t.Fatal(e)
	}
	receiptKey, e := guardianKey(workspace, true)
	if e != nil {
		t.Fatal(e)
	}
	s, e := nx.OpenGuardianSession(workspace, receiptKey)
	if e != nil {
		t.Fatal(e)
	}
	fault := errors.New("test interruption after exclusive publication")
	e = s.RunNX2Extraction(ctx, restoreName, nx.ValidPath, nx.CollisionKey, func(j *resource.LifecycleJournal, begin func(resource.JournalID, uint64) error, prepare func(monolith.TreeFingerprint, [32]byte) error) (bool, error) {
		var id resource.JournalID
		if _, e := rand.Read(id[:]); e != nil {
			return false, e
		}
		var stage *nx.FSStage
		sum, e := nx.Extract(ctx, bytes.NewReader(raw), ins, keys, nx.DefaultCodec, func(cat *nx.Catalogue) (nx.Stage, error) {
			charge := cat.Logical + uint64(len(cat.Entries)+1)*4096
			if e := begin(id, charge); e != nil {
				return nil, e
			}
			if e := j.Begin(id, charge); e != nil {
				return nil, e
			}
			st, stageErr := nx.NewFSStage(workspace, restoreName, id)
			stage = st
			return st, stageErr
		})
		if e != nil {
			return false, e
		}
		fp, e := nx.GuardianFingerprint(sum.Catalogue)
		if e != nil {
			return false, e
		}
		if e = prepare(fp, binding); e != nil {
			return false, e
		}
		if e = stage.Publish(); e != nil {
			return false, e
		}
		if e = j.Finish(id, false); e != nil {
			return true, e
		}
		return true, fault
	})
	if !errors.Is(e, fault) {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	rec, e := guardianInspect(workspace)
	if e != nil || rec.State != "published_pending_verification" {
		t.Fatal(rec, e)
	}
	cfg.recoveryID = rec.ID
	// Each refused operation must leave the receipt and actual file unchanged.
	reject := func(bad config) {
		t.Helper()
		if _, e := exchangeOpen(ctx, "exchange-reconcile", workspace, bad); e == nil {
			t.Fatal("bad reconciliation accepted")
		}
		r, e := guardianInspect(workspace)
		if e != nil || r.ID != rec.ID {
			t.Fatal("receipt lost", r, e)
		}
	}
	bad := cfg
	bad.ownerConfirmed = false
	reject(bad)
	bad = cfg
	bad.spin = b.RecipientPin
	reject(bad)
	bad = cfg
	bad.recoveryID = "00000000000000000000000000000000"
	reject(bad)
	wrong := q
	wrong.Password = "different public lab password"
	bad = cfg
	bad.private = &wrong
	reject(bad)
	wrong = q
	wrong.IdentityFile = eve.IdentityFile
	wrong.Unlock = eve.Unlock
	bad.private = &wrong
	reject(bad)
	wrong = q
	wrong.IdentityFile = ""
	wrong.Unlock = ""
	bad.private = &wrong
	reject(bad)
	wrong = q
	wrong.Password = ""
	bad.private = &wrong
	reject(bad)
	wrong = q
	wrong.ArchiveFile = filepath.Join(cr2.Workspace, cr2.ArchiveFile)
	bad.private = &wrong
	reject(bad)
	file := filepath.Join(workspace, restoreName, "LICENSE")
	changed := bytes.Clone(original)
	changed[0] ^= 1
	if e = os.WriteFile(file, changed, 0600); e != nil {
		t.Fatal(e)
	}
	reject(cfg)
	if e = os.WriteFile(file, original, 0600); e != nil {
		t.Fatal(e)
	}
	r, e := exchangeOpen(ctx, "exchange-reconcile", workspace, cfg)
	if e != nil || r.Recovery == nil || r.Recovery.State != "reconciled" || !r.Published {
		t.Fatal(r, e)
	}
	got, e := os.ReadFile(file)
	if e != nil || !bytes.Equal(got, original) {
		t.Fatal("reconciliation altered file", e)
	}
	rec, e = guardianInspect(workspace)
	if e != nil || rec.State != "clear" || rec.Charge != 0 {
		t.Fatal(rec, e)
	}
	if _, e = guardianInspect(parent); e == nil {
		t.Fatal("unrelated parent admitted")
	}
}
