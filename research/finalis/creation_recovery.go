//go:build go1.27 && nx2portable && finalis_lab

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
)

func creationWorkspace(parent string) error {
	if guardianWorkspace(parent) != nil || strings.HasPrefix(filepath.Base(parent), "VAULT-FINALIS-LAB-RESTORE-") {
		return nx.ErrStage
	}
	st, e := os.Lstat(parent)
	if e != nil || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		return nx.ErrStage
	}
	if _, e = os.Lstat(filepath.Join(parent, legacyArchiveName)); !errors.Is(e, os.ErrNotExist) {
		return nx.ErrStage
	}
	return nil
}
func recoverCreation(ctx context.Context, parent string, c config) (r report, err error) {
	r = result("exchange-recover-create", parent, c)
	q := c.private
	if q == nil || !c.privateLab || !c.publicImport || !c.ownerConfirmed || c.rpin != "" || q.ArchiveFile != "" || creationWorkspace(parent) != nil {
		return r, errIdentity
	}
	m, e := exchangeMode(c.mode)
	if e != nil {
		return r, e
	}
	card, i, e := exchangeContact(q, "sender", c.spin)
	if e != nil || i.SenderPin != c.spin {
		return r, errContact
	}
	res, sum, e := nx.RecoverFinalisArchive(ctx, parent, archiveName, c.recoveryID, c.ownerConfirmed, card.Sender, func(ins *nx.Inspection) (nx.Keys, error) {
		if _, e := credential.Admit(ins.Header, policy(m)); e != nil {
			return nx.Keys{}, e
		}
		p, e := exchangePassword(q, m)
		if e != nil {
			return nx.Keys{}, e
		}
		defer clear(p)
		b := credential.Factors{Password: p}
		if m != credential.Personal {
			_, k, _, e := loadIdentity(q)
			if e != nil {
				return nx.Keys{}, e
			}
			b.Private = k
		} else if q.IdentityFile != "" || q.Unlock != "" {
			return nx.Keys{}, errIdentity
		}
		return nx.OpenKeys(credential.SharedLimiter(), ins, b, policy(m))
	}, nx.DefaultCodec, nx.Limits{MaxLogical: maxLogical, MaxEntries: maxPublicFiles})
	r.ArchiveFile = archiveName
	r.ArchiveBytes = res.Bytes
	r.Published = res.Published
	r.Durable = res.Durable
	if e != nil {
		return r, e
	}
	for _, v := range sum.Catalogue.Entries {
		x := entry{Path: v.Path, Kind: "directory", Bytes: v.Size}
		if v.Kind == nx.KindFile {
			x.Kind = "file"
			x.SHA256 = hex.EncodeToString(v.Digest[:])
		}
		r.Entries = append(r.Entries, x)
	}
	return r, nil
}
