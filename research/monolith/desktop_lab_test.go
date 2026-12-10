package monolith

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopRecoveryBridge(t *testing.T) {
	if !DesktopRecoverySupported() {
		t.Skip("platform publication gated")
	}
	ctx := context.Background()
	p := t.TempDir()
	r, e := CreateDesktopRecoveryFixture(ctx, p, false)
	if e != nil || r.State != "published" || r.Charge != 0 {
		t.Fatal(r, e)
	}
	r, e = CreateDesktopRecoveryFixture(ctx, p, true)
	if e != nil || r.State != "published_pending_verification" || r.Charge != desktopCharge {
		t.Fatal(r, e)
	}
	file := filepath.Join(r.Workspace, r.Destination, "public", "readme.txt")
	before, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	x, e := DesktopRecoveryAction(ctx, r.Workspace, "inspect", "", false)
	if e != nil || x != r {
		t.Fatal(x, e)
	}
	for _, a := range []struct {
		id      string
		confirm bool
	}{{r.ID, false}, {"wrong", true}} {
		if _, e = DesktopRecoveryAction(ctx, r.Workspace, "reconcile-published", a.id, a.confirm); e == nil {
			t.Fatal("unauthorised reconciliation")
		}
	}
	after := append([]byte(nil), before...)
	after[0] ^= 1
	if e = os.WriteFile(file, after, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = DesktopRecoveryAction(ctx, r.Workspace, "reconcile-published", r.ID, true); e == nil {
		t.Fatal("tampering accepted")
	}
	if e = os.WriteFile(file, before, 0600); e != nil {
		t.Fatal(e)
	}
	x, e = DesktopRecoveryAction(ctx, r.Workspace, "reconcile-published", r.ID, true)
	if e != nil || x.State != "reconciled" || x.Charge != 0 {
		t.Fatal(x, e)
	}
	after, e = os.ReadFile(file)
	if e != nil || string(after) != string(before) {
		t.Fatal("published content lost", e)
	}
	if _, e = DesktopRecoveryAction(ctx, r.Workspace, "reconcile-published", r.ID, true); e == nil {
		t.Fatal("stale receipt accepted")
	}
	x, e = DesktopRecoveryAction(ctx, r.Workspace, "inspect", "", false)
	if e != nil || x.State != "clear" {
		t.Fatal(x, e)
	}
}
func TestDesktopRecoveryBridgeRejectsForeignWorkspace(t *testing.T) {
	if !DesktopRecoverySupported() {
		t.Skip("platform publication gated")
	}
	p := filepath.Join(t.TempDir(), "EVA-PUBLIC-RECOVERY-foreign")
	if e := os.Mkdir(p, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := DesktopRecoveryAction(context.Background(), p, "inspect", "", false); e == nil {
		t.Fatal("foreign path accepted")
	}
	d, e := os.ReadDir(p)
	if e != nil || len(d) != 0 {
		t.Fatal("foreign path mutated", d, e)
	}
}
