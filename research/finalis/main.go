//go:build go1.27 && nx2portable && finalis_lab

// FINALIS implements the VAULT 1.0 Experimental desktop engine.
// Public fixture operations require a separate, explicit laboratory build.
package main

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/labidentity"
	"github.com/claytonralph/Eva-Galaxy-Vault/research/monolith"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
)

const publicPassword = "FINALIS public demonstration password"
const archiveName = "PUBLIC-NOT-CONFIDENTIAL.egvx"
const legacyArchiveName = "public-fixture.egvx"

// Resolve only the two known laboratory names. Refuse ambiguity; legacy
// sessions remain readable, but new sessions always carry the public label.
func existingArchive(dir string) (string, error) {
	var found string
	for _, name := range []string{archiveName, legacyArchiveName} {
		path := filepath.Join(dir, name)
		_, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || found != "" {
			return "", errors.New("ambiguous or unavailable laboratory archive")
		}
		found = path
	}
	if found == "" {
		return "", os.ErrNotExist
	}
	return found, nil
}

const restoreName = "restored-public-fixture"
const maxLogical = nx.FinalisMaxLogical
const maxPublicFiles = nx.MaxEntries

type fixture map[string][]byte

func generated() fixture {
	b := make([]byte, 1<<20+12345)
	x := uint32(0xface9876)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x)
	}
	return fixture{"README.txt": []byte("VTM Labs FINALIS synthetic data. Never use public fixture credentials for private files.\n"), "docs/sample.txt": bytes.Repeat([]byte("Public synthetic compressible line.\n"), 16000), "docs/empty.txt": {}, "docs/naïve.txt": []byte("Public Unicode fixture\n"), "sample.bin": b}
}
func (f fixture) Entries() ([]nx.SourceEntry, error) {
	out := []nx.SourceEntry{{Path: "docs", Dir: true}, {Path: "empty-dir", Dir: true}}
	for p, b := range f {
		out = append(out, nx.SourceEntry{Path: p, Size: uint64(len(b))})
	}
	return out, nil
}
func (f fixture) Open(p string) (io.ReadCloser, error) {
	b, ok := f[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, nx.ErrCancelled
	}
	return r.r.Read(p)
}

type pathsFlag []string

func (p *pathsFlag) String() string     { return fmt.Sprint([]string(*p)) }
func (p *pathsFlag) Set(s string) error { *p = append(*p, s); return nil }
func fingerprint(b []byte) string       { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

type config struct {
	mode, recipient, sender, rpin, spin string
	compress, pad                       bool
	publicImport                        bool
	privateLab                          bool
	private                             *privateRequest
	recoveryID                          string
	ownerConfirmed                      bool
}

func (c config) keys() (credential.Mode, credential.Factors, credential.Factors, *nx.Signer, error) {
	var mode credential.Mode
	var a, b credential.Factors
	switch c.mode {
	case "PERSONAL":
		mode = credential.Personal
	case "QUANTUM":
		mode = credential.Quantum
	case "FORTRESS":
		mode = credential.Fortress
	default:
		return mode, a, b, nil, errors.New("invalid mode")
	}
	if c.privateLab {
		return c.privateKeys(mode)
	}
	if !publicFixturesEnabled {
		return mode, a, b, nil, errors.New("public test credentials disabled in this build")
	}
	if mode != credential.Quantum {
		p, e := credential.PreparePassword([]byte(publicPassword))
		if e != nil {
			return mode, a, b, nil, e
		}
		a.Password = p
		b.Password = bytes.Clone(p)
	}
	if mode != credential.Personal {
		if c.recipient != "recipient-alpha" && c.recipient != "recipient-beta" {
			return mode, a, b, nil, errors.New("recipient required")
		}
		seed := sha256.Sum256([]byte("VTM LABS PUBLIC TEST IDENTITY / X.VI / " + c.recipient))
		k, e := hpke.MLKEM768X25519().NewPrivateKey(seed[:])
		if e != nil {
			return mode, a, b, nil, e
		}
		if fingerprint(k.PublicKey().Bytes()) != c.rpin {
			return mode, a, b, nil, errors.New("recipient pin mismatch")
		}
		a.Recipient = k.PublicKey()
		b.Private = k
	} else if c.recipient != "" || c.rpin != "" {
		return mode, a, b, nil, errors.New("PERSONAL does not take a recipient")
	}
	if c.sender != "sender-alpha" && c.sender != "sender-beta" {
		return mode, a, b, nil, errors.New("sender required")
	}
	seed := sha256.Sum256([]byte("VTM LABS PUBLIC TEST IDENTITY / X.VI / " + c.sender))
	s, e := nx.NewSigner(seed[:])
	if e != nil {
		return mode, a, b, nil, e
	}
	if fingerprint(s.Public()) != c.spin {
		return mode, a, b, nil, errors.New("sender pin mismatch")
	}
	return mode, a, b, s, nil
}
func policy(m credential.Mode) credential.Policy {
	return credential.Policy{ExpectedMode: m, MaxSlots: credential.MaxSlots, MaxMemoryKiB: 262144, MaxWorkKiBPasses: credential.MaxOperationWorkKiBPasses}
}
func limiter() (*credential.Limiter, error) { return credential.SharedLimiter(), nil }

type entry struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Bytes  uint64 `json:"bytes"`
	SHA256 string `json:"sha256,omitempty"`
}
type ticket struct {
	Schema       int    `json:"schema"`
	Mode         string `json:"mode"`
	Recipient    string `json:"recipient"`
	Sender       string `json:"sender"`
	RecipientPin string `json:"recipient_pin"`
	SenderPin    string `json:"sender_pin"`
	Digest       string `json:"digest"`
	Compress     bool   `json:"compress"`
	Pad          bool   `json:"pad"`
	PublicImport bool   `json:"public_import,omitempty"`
	PrivateLab   bool   `json:"private_lab,omitempty"`
}

func (t ticket) config() config {
	return config{mode: t.Mode, recipient: t.Recipient, sender: t.Sender, rpin: t.RecipientPin, spin: t.SenderPin, compress: t.Compress, pad: t.Pad, publicImport: t.PublicImport, privateLab: t.PrivateLab}
}
func describe(dir string) (report, error) {
	r := result("describe", dir, config{})
	if e := workspace(dir); e != nil {
		return r, e
	}
	raw, e := nx.ReadFinalisFixture(filepath.Join(dir, "public-session.json"))
	if e != nil {
		return r, e
	}
	if len(raw) > 4096 {
		return r, errors.New("session metadata too large")
	}
	var t ticket
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&t); e != nil {
		return r, e
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return r, errors.New("trailing session metadata")
	}
	// This is a convenience record, not a trust or freshness authority.
	d, e := hex.DecodeString(t.Digest)
	if t.Schema != 1 || e != nil || len(d) != 32 {
		return r, errors.New("invalid session metadata")
	}
	if t.PrivateLab {
		validPin := func(p string) bool {
			b, e := hex.DecodeString(p)
			return e == nil && len(b) == 32 && hex.EncodeToString(b) == p
		}
		if !validPin(t.SenderPin) || t.Sender != "private-sender" || (t.Mode != "PERSONAL" && t.Mode != "QUANTUM" && t.Mode != "FORTRESS") || (t.Mode == "PERSONAL" && (t.Recipient != "" || t.RecipientPin != "")) || (t.Mode != "PERSONAL" && (t.Recipient != "private-recipient" || !validPin(t.RecipientPin))) {
			return r, errIdentity
		}
	} else {
		_, a, b, _, e := t.config().keys()
		defer clear(a.Password)
		defer clear(b.Password)
		if e != nil {
			return r, e
		}
	}
	r.PrivateLab = t.PrivateLab
	r.Mode = t.Mode
	r.SyntheticOnly = !t.PublicImport
	r.PublicImport = t.PublicImport
	r.ArchiveSHA = t.Digest
	r.Ticket = &t
	path, e := existingArchive(dir)
	if e != nil {
		return r, e
	}
	r.ArchiveFile = filepath.Base(path)
	return r, nil
}

type report struct {
	CreationCandidates []string                        `json:"creation_candidates"`
	Identity           *identityInfo                   `json:"identity,omitempty"`
	PrivateLab         bool                            `json:"private_lab"`
	Recovery           *monolith.DesktopRecoveryReport `json:"recovery,omitempty"`
	Ticket             *ticket                         `json:"ticket,omitempty"`
	Operation          string                          `json:"operation"`
	LabOnly            bool                            `json:"lab_only"`
	PublicImport       bool                            `json:"public_import"`
	SyntheticOnly      bool                            `json:"synthetic_only"`
	ProductionReady    bool                            `json:"production_ready"`
	Workspace          string                          `json:"workspace"`
	Mode               string                          `json:"mode"`
	ArchiveFile        string                          `json:"archive_file,omitempty"`
	ArchiveSHA         string                          `json:"archive_sha256,omitempty"`
	ArchiveBytes       uint64                          `json:"archive_bytes,omitempty"`
	Entries            []entry                         `json:"entries,omitempty"`
	Restored           string                          `json:"restored,omitempty"`
	Published          bool                            `json:"published"`
	Durable            bool                            `json:"durable,omitempty"`
	Residue            string                          `json:"residue,omitempty"`
	Pending            int                             `json:"journal_pending"`
	Retained           int                             `json:"journal_retained"`
	Error              string                          `json:"error,omitempty"`
}

func result(op, dir string, c config) report {
	return report{Operation: op, LabOnly: true, SyntheticOnly: !c.publicImport, PublicImport: c.publicImport, PrivateLab: c.privateLab, Workspace: dir, Mode: c.mode}
}

// Verification consumes authenticated plaintext without publishing any files.
type discardStage struct{}

func (discardStage) Directory(string) error         { return nil }
func (discardStage) BeginFile(string, uint64) error { return nil }
func (discardStage) Write([]byte) error             { return nil }
func (discardStage) EndFile() error                 { return nil }
func (discardStage) Abort() error                   { return nil }
func fixtureEntries(cat *nx.Catalogue, publicImport bool) ([]entry, error) {
	if cat == nil || cat.Logical > maxLogical {
		return nil, errors.New("not a bounded public fixture")
	}
	if publicImport {
		if len(cat.Entries) < 1 || len(cat.Entries) > maxPublicFiles {
			return nil, errors.New("public file count refused")
		}
		out := make([]entry, 0, len(cat.Entries))
		for _, e := range cat.Entries {
			if e.Kind != nx.KindFile || !nx.ValidPath(e.Path) || strings.Contains(e.Path, "/") {
				return nil, errors.New("public file catalogue refused")
			}
			out = append(out, entry{Path: e.Path, Kind: "file", Bytes: e.Size, SHA256: hex.EncodeToString(e.Digest[:])})
		}
		return out, nil
	}
	f := generated()
	if len(cat.Entries) != len(f)+2 {
		return nil, errors.New("not the public fixture catalogue")
	}
	out := make([]entry, 0, len(cat.Entries))
	for _, e := range cat.Entries {
		if e.Kind == nx.KindDirectory {
			if e.Path != "docs" && e.Path != "empty-dir" {
				return nil, errors.New("unexpected directory")
			}
			out = append(out, entry{Path: e.Path, Kind: "directory"})
			continue
		}
		b, ok := f[e.Path]
		if !ok || uint64(len(b)) != e.Size || sha256.Sum256(b) != e.Digest {
			return nil, errors.New("not the public fixture content")
		}
		out = append(out, entry{Path: e.Path, Kind: "file", Bytes: e.Size, SHA256: hex.EncodeToString(e.Digest[:])})
	}
	return out, nil
}
func workspace(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !strings.HasPrefix(filepath.Base(dir), "VAULT-FINALIS-LAB-") {
		return errors.New("select a generated FINALIS workspace")
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("workspace refused")
	}
	return nil
}
func create(ctx context.Context, parent string, c config, paths []string) (r report, err error) {
	r = result("create", "", c)
	m, a, b, s, e := c.keys()
	if e != nil {
		return r, e
	}
	defer clear(a.Password)
	defer clear(b.Password)
	if c.privateLab && m != credential.Quantum {
		if e := validateNewPassword(a.Password); e != nil {
			return r, e
		}
	}
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return r, errors.New("choose an absolute trusted workspace parent")
	}
	st, e := os.Lstat(parent)
	if e != nil || !st.IsDir() {
		return r, errors.New("workspace parent refused")
	}
	if nx.DefaultCodec == nil {
		return r, errors.New("portable codec unavailable")
	}
	var src nx.Source = generated()
	if c.publicImport {
		imported, err := nx.NewFinalisPublicSource(ctx, paths)
		if err != nil {
			return r, err
		}
		src = imported
	} else if len(paths) != 0 {
		return r, errors.New("explicit public-input acknowledgement required")
	}
	plan, e := nx.PlanArchive(ctx, src, nx.Options{Compress: c.compress, Pad: c.pad, Codec: nx.DefaultCodec})
	if e != nil {
		return r, e
	}
	lim, e := limiter()
	if e != nil {
		return r, e
	}
	dir, e := os.MkdirTemp(parent, "VAULT-FINALIS-LAB-")
	if e != nil {
		return r, e
	}
	r.Workspace = dir
	r.ArchiveFile = archiveName
	res, e := nx.CreateFinalisArchive(ctx, filepath.Join(dir, archiveName), plan, nx.SealParams{Limiter: lim, Mode: m, Factors: []credential.Factors{a}, Policy: policy(m), Argon: credential.ArgonProfile{MemoryKiB: 65536, Passes: 3, Lanes: 4}, Revision: 1}, s)
	r.Published = res.Published
	r.Durable = res.Durable
	r.Residue = res.Residue
	if e != nil {
		return r, e
	}
	if !res.Published || !res.Durable || res.Residue != "" {
		return r, errors.New("archive publication incomplete")
	}
	f, e := nx.OpenFinalisStream(filepath.Join(dir, archiveName), nx.FinalisMaxArchive)
	if e != nil {
		return r, e
	}
	r.ArchiveBytes = f.Size()
	h := sha256.New()
	n, e := io.Copy(h, contextReader{ctx, f})
	e = errors.Join(e, f.Close())
	if e != nil || uint64(n) != r.ArchiveBytes {
		return r, errors.Join(nx.ErrPublic, e)
	}
	r.ArchiveSHA = hex.EncodeToString(h.Sum(nil))
	if r.ArchiveBytes != res.Bytes {
		return r, errors.New("archive size mismatch")
	}
	t := ticket{Schema: 1, Mode: c.mode, Recipient: c.recipient, Sender: c.sender, RecipientPin: c.rpin, SenderPin: c.spin, Digest: r.ArchiveSHA, Compress: c.compress, Pad: c.pad, PublicImport: c.publicImport, PrivateLab: c.privateLab}
	meta, e := json.Marshal(t)
	if e != nil {
		return r, e
	}
	metaFile, e := os.OpenFile(filepath.Join(dir, "public-session.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return r, e
	}
	written, we := metaFile.Write(meta)
	if we == nil && written != len(meta) {
		we = io.ErrShortWrite
	}
	e = errors.Join(we, metaFile.Sync(), metaFile.Close())
	if e != nil {
		return r, e
	}
	r.Ticket = &t
	return r, nil
}
func verify(ctx context.Context, dir, digest string, c config) (r report, ins *nx.Inspection, err error) {
	r = result("verify", dir, c)
	if e := workspace(dir); e != nil {
		return r, nil, e
	}
	m, a, b, s, e := c.keys()
	if e != nil {
		return r, nil, e
	}
	defer clear(a.Password)
	defer clear(b.Password)
	path, e := existingArchive(dir)
	if e != nil {
		return r, nil, e
	}
	r.ArchiveFile = filepath.Base(path)
	f, e := nx.OpenFinalisStream(path, nx.FinalisMaxArchive)
	if e != nil {
		return r, nil, e
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	r.ArchiveBytes = f.Size()
	h := sha256.New()
	ins, e = nx.Inspect(ctx, io.TeeReader(f, h), r.ArchiveBytes, s.Public())
	if e != nil {
		return r, nil, e
	}
	if hex.EncodeToString(h.Sum(nil)) != digest || digest == "" {
		return r, nil, errors.New("archive differs from creation fingerprint")
	}
	r.ArchiveSHA = digest
	if e = f.Check(); e != nil {
		return r, nil, e
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return r, nil, e
	}
	lim, e := limiter()
	if e != nil {
		return r, nil, e
	}
	k, e := nx.OpenKeys(lim, ins, b, policy(m))
	if e != nil {
		return r, nil, e
	}
	defer k.Clear()
	sum, e := nx.Extract(ctx, f, ins, k, nx.DefaultCodec, func(cat *nx.Catalogue) (nx.Stage, error) {
		if _, e := fixtureEntries(cat, c.publicImport); e != nil {
			return nil, e
		}
		if (cat.Compress == nx.CompressZstd) != c.compress || (cat.Pad == nx.PadPadme) != c.pad {
			return nil, errors.New("authenticated policy differs from session settings")
		}
		return discardStage{}, nil
	})
	if e != nil {
		return r, nil, e
	}
	r.Entries, e = fixtureEntries(sum.Catalogue, c.publicImport)
	return r, ins, e
}
func restore(ctx context.Context, dir, digest string, c config) (r report, err error) {
	r = result("restore", dir, c)
	v, expected, e := verify(ctx, dir, digest, c)
	if e != nil {
		return r, e
	}
	r.ArchiveFile = v.ArchiveFile
	r.ArchiveSHA = v.ArchiveSHA
	r.ArchiveBytes = v.ArchiveBytes
	r.Entries = v.Entries
	m, a, b, s, e := c.keys()
	if e != nil {
		return r, e
	}
	defer clear(a.Password)
	defer clear(b.Password)
	lim, e := limiter()
	if e != nil {
		return r, e
	}
	if _, e = os.Lstat(filepath.Join(dir, restoreName)); !os.IsNotExist(e) {
		return r, errors.New("restore destination already exists or unavailable")
	}
	jp := filepath.Join(dir, "restore.vj01")
	if _, e = os.Lstat(jp); !os.IsNotExist(e) {
		return r, errors.New("existing journal retained; do not overwrite")
	}
	res, gs, e := extractAuthenticatedGuardian(ctx, filepath.Join(dir, v.ArchiveFile), dir, restoreName, s.Public(), func(got *nx.Inspection) (nx.Keys, error) {
		if got.Size != expected.Size || got.HH != expected.HH || got.StreamDigest != expected.StreamDigest || !bytes.Equal(got.Core, expected.Core) || !bytes.Equal(got.Trailer, expected.Trailer) {
			return nx.Keys{}, nx.ErrPublic
		}
		return nx.OpenKeys(lim, got, b, policy(m))
	}, nx.DefaultCodec, nx.Limits{MaxLogical: maxLogical, MaxEntries: maxPublicFiles})
	r.Published = res.Published
	r.Restored = res.Directory
	r.Residue = res.Residue
	r.Pending, r.Retained = gs.Accounting.Pending, gs.Accounting.Retained
	r.Recovery = guardianReport(dir, gs)
	if e != nil {
		return r, e
	}
	if !r.Published || r.Residue != "" || r.Pending != 0 || r.Retained != 0 {
		return r, errors.New("restore publication incomplete")
	}
	r.Entries, e = fixtureEntries(res.Summary.Catalogue, c.publicImport)
	return r, e
}
func main() {
	op := flag.String("op", "", "identities, identity-create/open, contact-export/inspect, exchange-create/verify/restore, create, describe, verify, restore, recovery-create/interruption/inspect/reconcile")
	recoveryID := flag.String("recovery-id", "", "exact displayed recovery ID")
	owner := flag.Bool("owner-confirmed", false, "explicitly confirm exclusive control of the public recovery workspace")
	dir := flag.String("workspace", "", "trusted parent (create) or generated workspace")
	digest := flag.String("digest", "", "creation SHA-256")
	var c config
	var paths pathsFlag
	listStdin := flag.Bool("public-files-stdin", false, "read explicit public file selection as JSON array from stdin")
	flag.Var(&paths, "public-file", "repeat for each explicitly non-confidential input file")
	flag.BoolVar(&c.publicImport, "public-import", false, "acknowledge publicly known test credentials; no confidential files")
	flag.StringVar(&c.mode, "mode", "PERSONAL", "")
	flag.StringVar(&c.recipient, "recipient", "", "")
	flag.StringVar(&c.sender, "sender", "", "")
	flag.StringVar(&c.rpin, "recipient-pin", "", "")
	flag.StringVar(&c.spin, "sender-pin", "", "")
	flag.BoolVar(&c.compress, "compress", false, "")
	flag.BoolVar(&c.pad, "pad", true, "")
	privateStdin := flag.Bool("private-stdin", false, "read bounded private laboratory request from stdin, never argv")
	flag.BoolVar(&c.privateLab, "private-lab", false, "private credentials for non-confidential laboratory data only")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	enc := json.NewEncoder(os.Stdout)
	if !publicFixturesEnabled && (*op == "identities" || strings.HasPrefix(*op, "recovery-") || ((!c.privateLab || !*privateStdin) && (*op == "create" || *op == "verify" || *op == "restore"))) {
		r := result(*op, *dir, c)
		r.Error = "public test operations disabled in this build"
		_ = enc.Encode(r)
		os.Exit(1)
	}
	if *op == "identities" {
		v, e := labidentity.PublicCatalogue()
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		_ = enc.Encode(v)
		return
	}
	var r report
	var e error
	c.recoveryID = *recoveryID
	c.ownerConfirmed = *owner
	if *privateStdin || c.privateLab {
		r = result(*op, *dir, c)
		if !*privateStdin || !c.privateLab || *listStdin || len(paths) != 0 || (*op != "identity-create" && *op != "identity-open" && *op != "identity-rewrap" && *op != "identity-rotate" && *op != "create" && *op != "verify" && *op != "restore" && *op != "exchange-create" && *op != "exchange-verify" && *op != "exchange-restore" && *op != "exchange-reconcile" && *op != "exchange-recover-create" && *op != "contact-export" && *op != "contact-inspect" && *op != "contact-trust" && *op != "contact-revoke" && *op != "contact-trusted") {
			e = errIdentity
		} else {
			const maxRequest = 16 << 20
			raw, re := io.ReadAll(io.LimitReader(os.Stdin, maxRequest+1))
			var req privateRequest
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			var extra any
			if re != nil || len(raw) > maxRequest || dec.Decode(&req) != nil || dec.Decode(&extra) != io.EOF || len(req.Unlock) > credential.PasswordInputMaxBytes || len(req.Password) > credential.PasswordInputMaxBytes || len(req.NewUnlock) > credential.PasswordInputMaxBytes || len(req.Files) > maxPublicFiles {
				e = errIdentity
			} else {
				c.private = &req
				paths = req.Files
				trustOp := *op == "contact-trust" || *op == "contact-revoke" || *op == "contact-trusted"
				exchangeOp := *op == "exchange-create" || *op == "exchange-verify" || *op == "exchange-restore" || *op == "exchange-reconcile" || *op == "exchange-recover-create"
				if (!trustOp && (req.TrustRole != "" || req.TrustPin != "")) || (!trustOp && !exchangeOp && req.TrustDir != "") {
					e = errContact
				}
				if ((*op != "create" && *op != "exchange-create") && len(paths) != 0) || (*op != "identity-rewrap" && *op != "identity-rotate" && (req.NewUnlock != "" || req.NewIdentityFile != "")) {
					e = errIdentity
				}
			}
			clear(raw)
		}
		if e != nil {
			r.Error = e.Error()
			_ = enc.Encode(r)
			os.Exit(1)
		}
	}
	if *listStdin {
		if *op != "create" || !c.publicImport || len(paths) != 0 {
			e = errors.New("public selection flags refused")
		} else {
			const maxSelectionBytes = 16 << 20
			raw, readErr := io.ReadAll(io.LimitReader(os.Stdin, maxSelectionBytes+1))
			if readErr != nil || len(raw) > maxSelectionBytes || json.Unmarshal(raw, &paths) != nil {
				e = errors.New("invalid public selection")
			}
		}
		if e != nil {
			r = result(*op, *dir, c)
			r.Error = e.Error()
			_ = enc.Encode(r)
			os.Exit(1)
		}
	}
	if (len(paths) > 0 && *op != "create" && *op != "exchange-create") || (c.publicImport && *op != "create" && *op != "verify" && *op != "restore" && *op != "exchange-create" && *op != "exchange-verify" && *op != "exchange-restore" && *op != "exchange-reconcile" && *op != "exchange-recover-create") {
		r = result(*op, *dir, c)
		r.Error = "public input flags refused for this operation"
		_ = enc.Encode(r)
		os.Exit(1)
	}
	switch *op {
	case "contact-trust", "contact-revoke", "contact-trusted":
		r = result(*op, *dir, c)
		var info identityInfo
		if !c.privateLab || c.publicImport || c.private == nil {
			e = errContact
		} else {
			info, e = manageTrust(*op, c.private)
		}
		if e == nil {
			r.Identity = &info
		}
	case "contact-export", "contact-inspect":
		r = result(*op, *dir, c)
		var info identityInfo
		if !c.privateLab || c.private == nil || c.publicImport || c.private.ArchiveFile != "" {
			e = errContact
		} else if *op == "contact-export" {
			info, e = exportContact(c.private)
		} else if c.private.IdentityFile != "" || c.private.Unlock != "" || c.private.Password != "" {
			e = errContact
		} else {
			_, info, e = readContact(c.private.ContactFile)
		}
		if e == nil {
			r.Identity = &info
		}
	case "exchange-create":
		r, e = exchangeCreate(ctx, *dir, c, paths)
	case "exchange-verify", "exchange-restore", "exchange-reconcile":
		r, e = exchangeOpen(ctx, *op, *dir, c)
	case "exchange-creation-status":
		r = result(*op, *dir, c)
		if c.privateLab || c.publicImport || c.ownerConfirmed || c.recoveryID != "" {
			e = errIdentity
		} else if e = creationWorkspace(*dir); e == nil {
			r.CreationCandidates, e = nx.FinalisCreationInventory(*dir, archiveName)
		}
	case "exchange-recover-create":
		r, e = recoverCreation(ctx, *dir, c)
	case "exchange-recovery-status":
		r = result(*op, *dir, c)
		r.Recovery, e = guardianInspect(*dir)
	case "identity-create", "identity-open", "identity-rewrap", "identity-rotate":
		r = result(*op, *dir, c)
		var info identityInfo
		if !c.privateLab || c.publicImport || c.private == nil || c.private.Password != "" {
			e = errIdentity
		} else if *op == "identity-create" {
			info, e = createIdentity(c.private)
		} else if *op == "identity-rewrap" {
			info, e = rewrapIdentity(c.private)
		} else if *op == "identity-rotate" {
			info, e = rotateIdentity(c.private)
		} else {
			info, _, _, e = loadIdentity(c.private)
		}
		if e == nil {
			r.Identity = &info
		}
	case "recovery-create", "recovery-interrupt", "recovery-inspect", "recovery-reconcile":
		r = result(*op, *dir, c)
		var rec monolith.DesktopRecoveryReport
		if *op == "recovery-create" || *op == "recovery-interrupt" {
			rec, e = monolith.CreateDesktopRecoveryFixture(ctx, *dir, *op == "recovery-interrupt")
		} else {
			action := "inspect"
			if *op == "recovery-reconcile" {
				action = "reconcile-published"
			}
			rec, e = monolith.DesktopRecoveryAction(ctx, *dir, action, *recoveryID, *owner)
		}
		r.Recovery = &rec
		r.Workspace = rec.Workspace
	case "create":
		r, e = create(ctx, *dir, c, paths)
	case "describe":
		r, e = describe(*dir)
	case "verify":
		r, _, e = verify(ctx, *dir, *digest, c)
	case "restore":
		r, e = restore(ctx, *dir, *digest, c)
	default:
		r = result(*op, *dir, c)
		e = errors.New("invalid operation")
	}
	if e != nil {
		r.Error = e.Error()
	}
	if err := enc.Encode(r); err != nil {
		os.Exit(1)
	}
	if e != nil {
		os.Exit(1)
	}
}
