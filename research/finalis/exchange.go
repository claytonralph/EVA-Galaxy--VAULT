//go:build go1.27 && nx2portable && finalis_lab

package main

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
)

// A contact is a public-key transport record, NOT a certificate or trust assertion.
// A separately obtained role-specific SHA-256 pin is required on every use.
const contactSchema = "EVAF-PUBLIC-CONTACT-LAB-1"
const contactLimit = 8192

// SHA-256 fingerprints from the frozen 1.0 public synthetic catalogue.
// Keep refusing these keys even when the fixture workflow is not compiled in.
var publicFixturePins = [...]string{
	"2fb76d623f034c8b95c665f7164b55b9b801ff7c52032f0254173a7a876605c3",
	"4925023e614e7a3d550c8152e093bba0ad8328c777dc17e39e64e264a867775d",
	"24814825308291401fd3d516ad38cf8d86b986360146e21ef00aeb3fd3ec5db4",
	"e306fcde0fbc47558627c6697294f1584be19a0a3f48e46eeb6780af1dfa3814",
}

var errContact = errors.New("public laboratory contact or independently confirmed fingerprint refused")

type contact struct {
	Schema    string `json:"schema"`
	Recipient []byte `json:"recipient_public"`
	Sender    []byte `json:"sender_public"`
}

func absoluteExt(p, ext string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && filepath.Ext(p) == ext
}
func (c contact) validate() (identityInfo, error) {
	var i identityInfo
	if c.Schema != contactSchema || len(c.Recipient) != credential.XWingPublicBytes || len(c.Sender) != nx.SignerPublic {
		return i, errContact
	}
	if _, e := hpke.MLKEM768X25519().NewPublicKey(c.Recipient); e != nil {
		return i, errContact
	}
	if _, e := mldsa.NewPublicKey(mldsa.MLDSA65(), c.Sender); e != nil {
		return i, errContact
	}
	i = identityInfo{fingerprint(c.Recipient), fingerprint(c.Sender)}
	for _, pin := range publicFixturePins {
		if pin == i.RecipientPin || pin == i.SenderPin {
			return identityInfo{}, errContact
		}
	}
	return i, nil
}
func readContact(path string) (contact, identityInfo, error) {
	var c contact
	var i identityInfo
	if !absoluteExt(path, ".egvc") {
		return c, i, errContact
	}
	f, e := nx.OpenFinalisStream(path, contactLimit)
	if e != nil {
		return c, i, errContact
	}
	raw, e := io.ReadAll(io.LimitReader(f, contactLimit+1))
	e = errors.Join(e, f.Close())
	if e != nil || len(raw) > contactLimit {
		return c, i, errContact
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&c) != nil || d.Decode(&extra) != io.EOF {
		return c, i, errContact
	}
	// Reject duplicates, alternate encodings and ambiguous representations by
	// requiring the canonical JSON exported by this implementation.
	canonical, e := json.Marshal(c)
	if e != nil || !bytes.Equal(raw, canonical) {
		return c, i, errContact
	}
	i, e = c.validate()
	return c, i, e
}
func exportContact(req *privateRequest) (identityInfo, error) {
	if req == nil || !absoluteExt(req.ContactFile, ".egvc") || req.Password != "" {
		return identityInfo{}, errContact
	}
	i, k, s, e := loadIdentity(req)
	if e != nil {
		return i, e
	}
	c := contact{contactSchema, k.PublicKey().Bytes(), s.Public()}
	if _, e = c.validate(); e != nil {
		return identityInfo{}, e
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return identityInfo{}, e
	}
	if e = nx.PublishFinalisLocal(req.ContactFile, raw); e != nil {
		return identityInfo{}, e
	}
	return i, nil
}
func exchangeMode(s string) (credential.Mode, error) {
	switch s {
	case "PERSONAL":
		return credential.Personal, nil
	case "QUANTUM":
		return credential.Quantum, nil
	case "FORTRESS":
		return credential.Fortress, nil
	}
	return 0, errIdentity
}
func exchangePassword(req *privateRequest, m credential.Mode) ([]byte, error) {
	if m == credential.Quantum {
		if req.Password != "" {
			return nil, errIdentity
		}
		return nil, nil
	}
	p, e := identityPassword(req.Password)
	if e != nil {
		return nil, e
	}
	if req.Unlock != "" {
		u, e := identityPassword(req.Unlock)
		if e != nil || bytes.Equal(p, u) {
			clear(p)
			clear(u)
			return nil, errIdentity
		}
		clear(u)
	}
	return p, nil
}
func exchangeCreate(ctx context.Context, parent string, c config, paths []string) (r report, err error) {
	r = result("exchange-create", "", c)
	q := c.private
	if q == nil || !c.publicImport || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || q.ArchiveFile != "" {
		return r, errIdentity
	}
	m, e := exchangeMode(c.mode)
	if e != nil {
		return r, e
	}
	i, _, s, e := loadIdentity(q)
	if e != nil || i.SenderPin != c.spin {
		return r, errIdentity
	}
	p, e := exchangePassword(q, m)
	if e != nil {
		return r, e
	}
	defer clear(p)
	if m != credential.Quantum {
		if e := validateNewPassword(p); e != nil {
			return r, e
		}
	}
	a := credential.Factors{Password: p}
	if m != credential.Personal {
		card, info, e := exchangeContact(q, "recipient", c.rpin)
		if e != nil || info.RecipientPin != c.rpin {
			return r, errContact
		}
		a.Recipient, e = hpke.MLKEM768X25519().NewPublicKey(card.Recipient)
		if e != nil {
			return r, errContact
		}
	} else if q.ContactFile != "" || q.TrustDir != "" || q.TrustRole != "" || q.TrustPin != "" || c.rpin != "" {
		return r, errContact
	}
	src, e := nx.NewFinalisPublicSource(ctx, paths)
	if e != nil {
		return r, e
	}
	plan, e := nx.PlanArchive(ctx, src, nx.Options{Compress: c.compress, Pad: c.pad, Codec: nx.DefaultCodec})
	if e != nil {
		return r, e
	}
	st, e := os.Lstat(parent)
	if e != nil || !st.IsDir() {
		return r, errIdentity
	}
	dir, e := os.MkdirTemp(parent, "VAULT-FINALIS-LAB-EXCHANGE-")
	if e != nil {
		return r, e
	}
	r.Workspace = dir
	r.ArchiveFile = archiveName
	res, e := nx.CreateFinalisArchive(ctx, filepath.Join(dir, archiveName), plan, nx.SealParams{Limiter: credential.SharedLimiter(), Mode: m, Factors: []credential.Factors{a}, Policy: policy(m), Argon: credential.ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}, Revision: 1}, s)
	r.Published, r.Durable, r.Residue, r.ArchiveBytes = res.Published, res.Durable, res.Residue, res.Bytes
	if e != nil {
		return r, e
	}
	if !r.Published || !r.Durable || r.Residue != "" {
		return r, errors.New("archive publication incomplete")
	}
	return r, nil
}
func exchangeOpen(ctx context.Context, op, parent string, c config) (r report, err error) {
	r = result(op, "", c)
	q := c.private
	if q == nil || !c.publicImport || !absoluteExt(q.ArchiveFile, ".egvx") || c.rpin != "" {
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
	// The public pass precedes password preparation, local private-key loading,
	// and all output creation. A sender's private signing key is never needed.
	f, e := nx.OpenFinalisStream(q.ArchiveFile, nx.FinalisMaxArchive)
	if e != nil {
		return r, e
	}
	defer func() {
		if f != nil {
			err = errors.Join(err, f.Close())
		}
	}()
	h := sha256.New()
	ins, e := nx.Inspect(ctx, io.TeeReader(f, h), f.Size(), card.Sender)
	if e != nil {
		return r, e
	}
	if _, e = credential.Admit(ins.Header, policy(m)); e != nil {
		return r, e
	}
	p, e := exchangePassword(q, m)
	if e != nil {
		return r, e
	}
	defer clear(p)
	b := credential.Factors{Password: p}
	if m != credential.Personal {
		_, k, _, e := loadIdentity(q)
		if e != nil {
			return r, e
		}
		b.Private = k
	} else if q.IdentityFile != "" || q.Unlock != "" {
		return r, errIdentity
	}
	k, e := nx.OpenKeys(credential.SharedLimiter(), ins, b, policy(m))
	if e != nil {
		return r, e
	}
	defer k.Clear()
	if e = f.Check(); e != nil {
		return r, e
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return r, e
	}
	sum, e := nx.Extract(ctx, f, ins, k, nx.DefaultCodec, func(cat *nx.Catalogue) (nx.Stage, error) {
		if cat.Logical > maxLogical || len(cat.Entries) > maxPublicFiles {
			return nil, nx.ErrStage
		}
		return discardStage{}, nil
	})
	if e != nil {
		return r, e
	}
	e = f.Close()
	f = nil
	if e != nil {
		return r, e
	}
	r.ArchiveSHA = hex.EncodeToString(h.Sum(nil))
	r.ArchiveBytes = ins.Size
	r.ArchiveFile = filepath.Base(q.ArchiveFile)
	for _, v := range sum.Catalogue.Entries {
		x := entry{Path: v.Path, Kind: "directory", Bytes: v.Size}
		if v.Kind == nx.KindFile {
			x.Kind = "file"
			x.SHA256 = hex.EncodeToString(v.Digest[:])
		}
		r.Entries = append(r.Entries, x)
	}
	if op == "exchange-verify" {
		return r, nil
	}
	if op == "exchange-reconcile" {
		r.Workspace = parent
		binding, be := nx.GuardianArchiveBinding(ins)
		if be != nil {
			return r, be
		}
		r.Recovery, e = guardianReconcile(ctx, parent, c.recoveryID, c.ownerConfirmed, sum.Catalogue, binding)
		if e != nil {
			return r, e
		}
		r.Published = true
		r.Restored = filepath.Join(parent, restoreName)
		return r, nil
	}
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return r, errIdentity
	}
	st, e := os.Lstat(parent)
	if e != nil || !st.IsDir() {
		return r, errIdentity
	}
	dir, e := os.MkdirTemp(parent, "VAULT-FINALIS-LAB-RESTORE-")
	if e != nil {
		return r, e
	}
	r.Workspace = dir
	res, gs, e := extractAuthenticatedGuardian(ctx, q.ArchiveFile, dir, restoreName, card.Sender, func(got *nx.Inspection) (nx.Keys, error) {
		if got.Size != ins.Size || got.HH != ins.HH || got.StreamDigest != ins.StreamDigest || !bytes.Equal(got.Core, ins.Core) || !bytes.Equal(got.Trailer, ins.Trailer) {
			return nx.Keys{}, nx.ErrPublic
		}
		return nx.OpenKeys(credential.SharedLimiter(), got, b, policy(m))
	}, nx.DefaultCodec, nx.Limits{MaxLogical: maxLogical, MaxEntries: maxPublicFiles})
	r.Published, r.Restored, r.Residue = res.Published, res.Directory, res.Residue
	r.Pending, r.Retained = gs.Accounting.Pending, gs.Accounting.Retained
	r.Recovery = guardianReport(dir, gs)
	if e != nil {
		return r, e
	}
	if !r.Published || r.Residue != "" || r.Pending != 0 || r.Retained != 0 {
		return r, errors.New("restore publication incomplete")
	}
	return r, nil
}
