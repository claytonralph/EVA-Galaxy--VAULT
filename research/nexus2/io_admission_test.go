//go:build go1.27

package nexus2

import (
	"bytes"
	"context"
	"errors"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/space"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

type shortNX2Writer struct {
	calls, failAt int
	failure       error
}

func (w *shortNX2Writer) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.failAt {
		return len(p) - 1, w.failure
	}
	return len(p), nil
}
func TestNX2WriteFailures(t *testing.T) {
	ctx := context.Background()
	f := modeFixtures(t)[1]
	plan, e := PlanArchive(ctx, smallSource(), Options{})
	if e != nil {
		t.Fatal(e)
	}
	var good bytes.Buffer
	if _, e = Write(ctx, &good, plan, sealParams(t, f), signer(t)); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"short", "io-error"} {
		for _, point := range []int{1, 2, int(plan.N) + 2} {
			t.Run(mode+"/"+strconv.Itoa(point), func(t *testing.T) {
				var failure error
				want := io.ErrShortWrite
				if mode == "io-error" {
					failure = io.ErrClosedPipe
					want = failure
				}
				w := &shortNX2Writer{failAt: point, failure: failure}
				if _, e := Write(ctx, w, plan, sealParams(t, f), signer(t)); !errors.Is(e, want) {
					t.Fatalf("write %d: %v", point, e)
				}
			})
		}
	}
}
func TestNX2CapacityGateBeforeStaging(t *testing.T) {
	ctx := context.Background()
	f := modeFixtures(t)[1]
	archive := writeArchive(t, t.TempDir(), f, smallSource(), Options{})
	parent := t.TempDir()
	_, release, e := extractionCapacity.Try(ctx, parent, space.Demand{StagingBytes: 1})
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	r, e := ExtractFile(ctx, archive, parent, "restored", signer(t).Public(), opener(t, f), nil, Limits{}, nil)
	if !errors.Is(e, ErrStage) || r.Published || r.Residue != "" {
		t.Fatal(r, e)
	}
	entries, e := os.ReadDir(parent)
	if e != nil || len(entries) != 0 {
		t.Fatal("staging before admission", entries, e)
	}
	if _, e = os.Stat(filepath.Join(parent, "restored")); !os.IsNotExist(e) {
		t.Fatal(e)
	}
	release()
	r, e = ExtractFile(ctx, archive, parent, "restored", signer(t).Public(), opener(t, f), nil, Limits{}, nil)
	if e != nil || !r.Published {
		t.Fatal(r, e)
	}
}

func TestNX2PostRenameSyncFailureRetainsAccounting(t *testing.T) {
	if !NoReplaceAtomic {
		t.Skip("no native primitive")
	}
	ctx := context.Background()
	f := modeFixtures(t)[1]
	dir := t.TempDir()
	archive := writeArchive(t, dir, f, smallSource(), Options{})
	parent := t.TempDir()
	j, e := resource.OpenLifecycleJournal(filepath.Join(dir, "nx2.vj01"))
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	injected := errors.New("synthetic parent sync failure")
	r, e := extractFileWithPublish(ctx, archive, parent, "restored", signer(t).Public(), opener(t, f), nil, Limits{}, j, func(s *FSStage) error { return s.publishWithParentSync(func(string) error { return injected }) })
	if !errors.Is(e, injected) || !errors.Is(e, ErrStage) || !r.Published || r.Residue != "" {
		t.Fatal(r, e)
	}
	if data, e := os.ReadFile(filepath.Join(r.Directory, "e.txt")); e != nil || string(data) != "hello" {
		t.Fatal(e, string(data))
	}
	snap, e := j.Snapshot()
	if e != nil || snap.Pending != 0 || snap.Retained != 1 {
		t.Fatal(snap, e)
	}
}

// A filesystem without directory durability must fail before any staging or
// accounting record; a partially created stage must be reported even without
// the optional test journal. Neither path authorises automatic deletion.
func TestNX2ExtractionPreflightAndPartialStage(t *testing.T) {
	ctx := context.Background()
	f := modeFixtures(t)[1]
	archive := writeArchive(t, t.TempDir(), f, smallSource(), Options{})
	for _, withJournal := range []bool{false, true} {
		t.Run(strconv.FormatBool(withJournal), func(t *testing.T) {
			parent := t.TempDir()
			var j *resource.LifecycleJournal
			if withJournal {
				var e error
				j, e = resource.OpenLifecycleJournal(filepath.Join(t.TempDir(), "nx2.vj01"))
				if e != nil {
					t.Fatal(e)
				}
				defer j.Close()
			}
			injected := errors.New("synthetic unsupported directory sync")
			r, e := extractFileWithHooks(ctx, archive, parent, "restored", signer(t).Public(), opener(t, f), nil, Limits{}, j, (*FSStage).Publish, func(string) error { return injected }, func(string, string, resource.JournalID) (*FSStage, error) {
				t.Fatal("staging invoked before durability admission")
				return nil, ErrStage
			})
			if !errors.Is(e, ErrStage) || r.Published || r.Residue != "" || len(listDir(t, parent)) != 0 {
				t.Fatal(r, e)
			}
			if j != nil {
				s, e := j.Snapshot()
				if e != nil || s.Pending != 0 || s.Retained != 0 {
					t.Fatal(s, e)
				}
			}
			r, e = extractFileWithHooks(ctx, archive, parent, "restored", signer(t).Public(), opener(t, f), nil, Limits{}, j, (*FSStage).Publish, func(string) error { return nil }, func(p, n string, id resource.JournalID) (*FSStage, error) {
				s, e := NewFSStage(p, n, id)
				if e != nil {
					t.Fatal(e)
				}
				if e = s.root.Close(); e != nil {
					t.Fatal(e)
				}
				return nil, ErrStage
			})
			if !errors.Is(e, ErrStage) || r.Published || r.Residue == "" {
				t.Fatal(r, e)
			}
			if st, e := os.Stat(r.Residue); e != nil || !st.IsDir() {
				t.Fatal(st, e)
			}
			if j != nil {
				s, e := j.Snapshot()
				if e != nil || s.Pending != 0 || s.Retained != 1 {
					t.Fatal(s, e)
				}
			}
		})
	}
}
