//go:build go1.27 && nx2portable && finalis_lab

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"github.com/claytonralph/Eva-Galaxy-Vault/research/monolith"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
	"os"
	"path/filepath"
	"strings"
)

func guardianReport(parent string, st monolith.RecoveryStatus) *monolith.DesktopRecoveryReport {
	r := &monolith.DesktopRecoveryReport{Workspace: parent, State: "clear", Charge: st.Accounting.DiskBytes, Prepared: st.Prepared, StagePresent: st.StagePresent, DestinationPresent: st.DestinationPresent, LogicalBytes: st.Fingerprint.Bytes}
	if st.IntentPresent {
		r.State = "blocked"
		r.ID = hex.EncodeToString(st.ID[:])
		r.Stage = st.Stage
		r.Destination = st.Destination
		if st.Prepared && !st.StagePresent && st.DestinationPresent {
			r.State = "published_pending_verification"
		}
		if !st.StagePresent && !st.DestinationPresent {
			r.State = "absent_pending_owner_check"
		}
	}
	return r
}
func guardianWorkspace(parent string) error {
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || !strings.HasPrefix(filepath.Base(parent), "VAULT-FINALIS-LAB-") {
		return monolith.ErrRecovery
	}
	i, e := os.Lstat(parent)
	if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
		return monolith.ErrRecovery
	}
	return nil
}
func guardianInspect(parent string) (r *monolith.DesktopRecoveryReport, err error) {
	if e := guardianWorkspace(parent); e != nil {
		return nil, e
	}
	s, e := openAuthenticatedGuardian(parent)
	if e != nil {
		return nil, e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	st, e := s.Status()
	if e != nil {
		return nil, e
	}
	return guardianReport(parent, st), nil
}
func guardianReconcile(ctx context.Context, parent, idHex string, owner bool, cat *nx.Catalogue, binding [32]byte) (r *monolith.DesktopRecoveryReport, err error) {
	if !owner || guardianWorkspace(parent) != nil {
		return nil, monolith.ErrRecovery
	}
	var id resource.JournalID
	b, e := hex.DecodeString(idHex)
	if e != nil || len(b) != len(id) {
		return nil, monolith.ErrRecovery
	}
	copy(id[:], b)
	fp, e := nx.GuardianFingerprint(cat)
	if e != nil {
		return nil, e
	}
	s, e := openAuthenticatedGuardian(parent)
	if e != nil {
		return nil, e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	st, e := s.Status()
	if e != nil || st.Destination != restoreName {
		return nil, errors.Join(monolith.ErrRecovery, e)
	}
	if e = s.ReconcileNX2Published(ctx, id, owner, fp, binding, nx.ValidPath, nx.CollisionKey); e != nil {
		return nil, e
	}
	st, e = s.Status()
	if e != nil {
		return nil, e
	}
	r = guardianReport(parent, st)
	r.State = "reconciled"
	return r, nil
}
