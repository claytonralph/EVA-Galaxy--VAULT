package monolith

// Desktop bridge for a generated, non-sensitive fixture only. This is not a
// signed A1 archive, an allocated format, or an operational recovery API.
import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

const desktopMarker = "EVA-PUBLIC-RECOVERY-LAB-v1\n"
const desktopMarkerName = "PUBLIC-RECOVERY-LAB.txt"
const desktopDestination = "restored-public"
const desktopCharge = 4 << 20

var errSimulated = errors.New("simulated post-rename sync failure")

type DesktopRecoveryReport struct {
	Workspace          string `json:"workspace"`
	State              string `json:"state"`
	ID                 string `json:"id,omitempty"`
	Destination        string `json:"destination,omitempty"`
	Stage              string `json:"stage,omitempty"`
	Charge             uint64 `json:"charge"`
	LogicalBytes       uint64 `json:"logical_bytes"`
	Prepared           bool   `json:"prepared"`
	StagePresent       bool   `json:"stage_present"`
	DestinationPresent bool   `json:"destination_present"`
}

func DesktopRecoverySupported() bool { return nativePublishSupported }

// A fresh random key per generated run; no archive or key is persisted. The
// nonce schedule is a fixture implementation, not a production proposal.
type desktopSink struct {
	bytes.Buffer
	a     cipher.AEAD
	hh    [32]byte
	count uint64
}

func desktopNonce(i uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], i)
	return n
}
func (s *desktopSink) Record(p []byte) error {
	prefix := Prefix(s.count, uint32(len(p)+s.a.Overhead()))
	ct := s.a.Seal(nil, desktopNonce(s.count), p, AAD(s.hh, prefix))
	s.Write(prefix[:])
	s.Write(ct)
	s.count++
	return nil
}
func (s *desktopSink) Abort() error { clear(s.Bytes()); s.Reset(); return nil }

func desktopWorkspace(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.HasPrefix(filepath.Base(path), "EVA-PUBLIC-RECOVERY-") {
		return ErrRecovery
	}
	st, e := os.Lstat(path)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return ErrRecovery
	}
	root, e := os.OpenRoot(path)
	if e != nil {
		return e
	}
	defer root.Close()
	got, e := root.Stat(".")
	if e != nil || !os.SameFile(st, got) {
		return ErrRecovery
	}
	m, e := root.Lstat(desktopMarkerName)
	if e != nil || !m.Mode().IsRegular() || m.Size() != int64(len(desktopMarker)) {
		return ErrRecovery
	}
	b, e := root.ReadFile(desktopMarkerName)
	if e != nil || string(b) != desktopMarker {
		return ErrRecovery
	}
	// Inspection must never create a new lock or journal in an unrelated folder.
	for _, name := range []string{lockName, journalName} {
		i, e := root.Lstat(name)
		if e != nil || !i.Mode().IsRegular() {
			return ErrRecovery
		}
	}
	return nil
}
func desktopReport(path string, s *RecoverySession) (DesktopRecoveryReport, error) {
	r := DesktopRecoveryReport{Workspace: path, State: "clear"}
	st, e := s.Status()
	if e != nil {
		return r, e
	}
	if !st.IntentPresent {
		return r, nil
	}
	if st.Destination != desktopDestination || st.Charge != desktopCharge {
		return r, ErrRecovery
	}
	r.State = "blocked"
	r.ID = hex.EncodeToString(st.ID[:])
	r.Stage = st.Stage
	r.Destination = st.Destination
	r.Charge = st.Accounting.DiskBytes
	r.Prepared = st.Prepared
	r.StagePresent = st.StagePresent
	r.DestinationPresent = st.DestinationPresent
	r.LogicalBytes = st.Fingerprint.Bytes
	if st.Prepared && !st.StagePresent && st.DestinationPresent {
		r.State = "published_pending_verification"
	}
	if !st.StagePresent && !st.DestinationPresent {
		r.State = "absent_pending_owner_check"
	}
	return r, nil
}

// CreateDesktopRecoveryFixture creates a private fresh child directory. Never
// accepts user content, passwords, archive paths or key material.
func CreateDesktopRecoveryFixture(ctx context.Context, parent string, interrupt bool) (r DesktopRecoveryReport, err error) {
	if !DesktopRecoverySupported() {
		return r, ErrPublishUnsupported
	}
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return r, ErrRecovery
	}
	st, e := os.Lstat(parent)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return r, ErrRecovery
	}
	path, e := os.MkdirTemp(parent, "EVA-PUBLIC-RECOVERY-")
	if e != nil {
		return r, e
	}
	r.Workspace = path
	// On failure retain the workspace and report its path, never delete unknown data.
	defer func() {
		if err != nil {
			err = fmt.Errorf("workspace %q retained: %w", path, err)
		}
	}()
	if e = os.WriteFile(filepath.Join(path, desktopMarkerName), []byte(desktopMarker), 0600); e != nil {
		return r, e
	}
	s, e := OpenRecoverySession(path)
	if e != nil {
		return r, e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	var key [32]byte
	if _, e = rand.Read(key[:]); e != nil {
		return r, e
	}
	defer clear(key[:])
	block, e := aes.NewCipher(key[:])
	if e != nil {
		return r, e
	}
	a, e := cipher.NewGCM(block)
	if e != nil {
		return r, e
	}
	var id resource.JournalID
	if _, e = rand.Read(id[:]); e != nil {
		return r, e
	}
	sink := &desktopSink{a: a, hh: sha256.Sum256([]byte("EVA desktop synthetic recovery fixture v1"))}
	defer sink.Abort()
	text := []byte(strings.Repeat("Public EVA-GALAXY recovery demonstration.\n", 8192))
	entries := []SourceEntry{{Path: "public", Directory: true}, {Path: "public/readme.txt", Size: uint64(len(text)), Reader: bytes.NewReader(text)}, {Path: "public/empty.txt", Reader: bytes.NewReader(nil)}}
	lim := LogicalLimits{Entries: 3, FileBytes: 1 << 20, TotalBytes: 1 << 20}
	if _, e = WriteRawContent(ctx, entries, lim, sink); e != nil {
		return r, e
	}
	ops := publicationOps{nativeRenameExclusive, (*os.File).Sync}
	renamed := false
	if interrupt {
		ops.rename = func(f *os.File, a, b string) error { e := nativeRenameExclusive(f, a, b); renamed = e == nil; return e }
		ops.sync = func(f *os.File) error {
			if renamed {
				return errSimulated
			}
			return f.Sync()
		}
	}
	result, e := s.publish(ctx, id, desktopCharge, desktopDestination, bytes.NewReader(sink.Bytes()), sink.hh, Limits{sink.count, uint64(sink.Len())}, lim, func(i uint64, aad, ct []byte) ([]byte, error) { return a.Open(nil, desktopNonce(i), ct, aad) }, nil, ops)
	if interrupt {
		if !errors.Is(e, errSimulated) || !result.Published || !result.Retained {
			return r, errors.Join(ErrRecovery, e)
		}
	} else if e != nil || !result.Published || result.Retained {
		return r, errors.Join(ErrRecovery, e)
	}
	r, e = desktopReport(path, s)
	if e != nil {
		return r, e
	}
	if interrupt && r.State != "published_pending_verification" || !interrupt && r.State != "clear" {
		return r, ErrRecovery
	}
	if !interrupt {
		r.State = "published"
		r.Destination = desktopDestination
		r.DestinationPresent = true
		r.LogicalBytes = uint64(len(text))
	}
	return r, nil
}

// Reinspect under the kernel lock. Reconciliation requires the exact ID
// displayed to the owner; a stale desktop report cannot clear a new receipt.
func DesktopRecoveryAction(ctx context.Context, path, action, id string, confirmed bool) (r DesktopRecoveryReport, err error) {
	if !DesktopRecoverySupported() {
		return r, ErrPublishUnsupported
	}
	if e := desktopWorkspace(path); e != nil {
		return r, e
	}
	s, e := OpenRecoverySession(path)
	if e != nil {
		return r, e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	r, e = desktopReport(path, s)
	if e != nil {
		return r, e
	}
	if action == "inspect" {
		return r, nil
	}
	if action != "reconcile-published" || !confirmed || id != r.ID || r.State != "published_pending_verification" {
		return r, ErrRecovery
	}
	st, e := s.Status()
	if e != nil {
		return r, e
	}
	if e = s.ReconcilePublished(ctx, st.ID, true); e != nil {
		return r, e
	}
	r, e = desktopReport(path, s)
	if e == nil && r.State == "clear" {
		r.State = "reconciled"
		r.Destination = desktopDestination
		r.DestinationPresent = true
		r.LogicalBytes = st.Fingerprint.Bytes
	}
	return r, e
}
