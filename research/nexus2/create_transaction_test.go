//go:build go1.27

package nexus2

import (
	"context"
	"errors"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/space"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestNX2CreateTransaction(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	f := modeFixtures(t)[1]
	plan, e := PlanArchive(ctx, smallSource(), Options{})
	if e != nil {
		t.Fatal(e)
	}
	sp, sig := sealParams(t, f), signer(t)
	t.Run("capacity-before-staging", func(t *testing.T) {
		_, release, e := extractionCapacity.Try(ctx, dir, space.Demand{StagingBytes: 1})
		if e != nil {
			t.Fatal(e)
		}
		defer release()
		r, e := CreateFile(ctx, filepath.Join(dir, "blocked.egvx"), plan, sp, sig)
		if !errors.Is(e, ErrStage) || r.Published || r.Residue != "" || len(listDir(t, dir)) != 0 {
			t.Fatal(r, e)
		}
	})
	t.Run("cancel-before-staging", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		cancel()
		r, e := CreateFile(c, filepath.Join(dir, "cancel.egvx"), plan, sp, sig)
		if !errors.Is(e, ErrCancelled) || r.Published || len(listDir(t, dir)) != 0 {
			t.Fatal(r, e)
		}
	})
	t.Run("published-but-sync-failed", func(t *testing.T) {
		p := filepath.Join(dir, "uncertain.egvx")
		injected := errors.New("injected parent sync failure")
		r, e := createFileWithSync(ctx, p, plan, sp, sig, func(string) error { return injected })
		if !errors.Is(e, injected) || !errors.Is(e, ErrStage) || !r.Published || r.Durable || r.Residue != "" {
			t.Fatal(r, e)
		}
		file, e := os.Open(p)
		if e != nil {
			t.Fatal(e)
		}
		defer file.Close()
		if _, e = Inspect(ctx, file, r.Bytes, sig.Public()); e != nil {
			t.Fatal(e)
		}
		r, e = CreateFile(ctx, p, plan, sp, sig)
		if !errors.Is(e, ErrStage) || r.Published {
			t.Fatal(r, e)
		}
	})
	t.Run("durable", func(t *testing.T) {
		p := filepath.Join(dir, "success.egvx")
		r, e := CreateFile(ctx, p, plan, sp, sig)
		if e != nil || !r.Published || !r.Durable || r.Residue != "" {
			t.Fatal(r, e)
		}
	})
	inv, e := RecoveryInventory(dir)
	if e != nil || len(inv) != 0 {
		t.Fatal(inv, e)
	}
}

func TestNX2StageOwnershipRefusal(t *testing.T) {
	for _, action := range []string{"abort", "publish"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			var id resource.JournalID
			id[0] = 1
			s, e := NewFSStage(dir, "destination", id)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.Rename(s.Dir(), filepath.Join(dir, "moved")); e != nil {
				// Native Windows pins the stage against rename. Verify refusal
				// leaves its identity intact, and owned cleanup still works.
				if runtime.GOOS == "windows" && (errors.Is(e, syscall.Errno(32)) || errors.Is(e, syscall.Errno(5))) {
					if !sameOwnedPath(s.Dir(), s.owned) {
						t.Fatal("stage identity lost", e)
					}
					if e = s.Abort(); e != nil {
						t.Fatal(e)
					}
					if _, e = os.Lstat(s.Dir()); !os.IsNotExist(e) {
						t.Fatal("owned stage not removed", e)
					}
					return
				}
				_ = s.Abort()
				t.Fatal(e)
			}
			if e = os.Mkdir(s.Dir(), 0700); e != nil {
				t.Fatal(e)
			}
			marker := filepath.Join(s.Dir(), "unowned.txt")
			if e = os.WriteFile(marker, []byte("unowned"), 0600); e != nil {
				t.Fatal(e)
			}
			if action == "abort" {
				e = s.Abort()
			} else {
				e = s.Publish()
				_ = s.Abort()
			}
			if !errors.Is(e, ErrStage) || s.published {
				t.Fatal(e, s.published)
			}
			b, e := os.ReadFile(marker)
			if e != nil || string(b) != "unowned" {
				t.Fatal("unowned content removed", e)
			}
		})
	}
}

// A competing destination appears after preflight but before commit.
type competingCreateSource struct {
	Source
	beforeOpen func()
}

func (s *competingCreateSource) Open(path string) (io.ReadCloser, error) {
	if s.beforeOpen != nil {
		f := s.beforeOpen
		s.beforeOpen = nil
		f()
	}
	return s.Source.Open(path)
}
func TestNX2CreatePublicationRace(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dest := filepath.Join(dir, "race.egvx")
	src := &competingCreateSource{Source: smallSource()}
	plan, e := PlanArchive(ctx, src, Options{})
	if e != nil {
		t.Fatal(e)
	}
	src.beforeOpen = func() {
		if e := os.WriteFile(dest, []byte("competitor"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	f := modeFixtures(t)[1]
	r, e := CreateFile(ctx, dest, plan, sealParams(t, f), signer(t))
	if !errors.Is(e, ErrStage) || r.Published || r.Residue != "" {
		t.Fatal(r, e)
	}
	b, e := os.ReadFile(dest)
	if e != nil || string(b) != "competitor" {
		t.Fatal("competing destination changed", e)
	}
	inv, e := RecoveryInventory(dir)
	if e != nil || len(inv) != 0 {
		t.Fatal(inv, e)
	}
}
