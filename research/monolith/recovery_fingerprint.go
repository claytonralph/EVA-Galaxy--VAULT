package monolith

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// TreeFingerprint binds the synthetic logical paths, types, sizes and file
// digests, not ACLs, timestamps, hardlink identity or archive credentials.
// Local receipts are checksummed, not authenticated against a hostile owner.
type TreeFingerprint struct {
	Entries, Bytes uint64
	Digest         [32]byte
}

func fingerprintEntries(entries map[string]diskEntry) (TreeFingerprint, error) {
	return fingerprintEntriesWithRules(entries, validPath)
}
func fingerprintEntriesWithRules(entries map[string]diskEntry, valid func(string) bool) (TreeFingerprint, error) {
	var r TreeFingerprint
	if len(entries) > MaxEntriesLab {
		return r, ErrRecovery
	}
	paths := make([]string, 0, len(entries))
	for p := range entries {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	h.Write([]byte("EVA-GUARDIAN-LAB-TREE-1\x00"))
	var hdr [11]byte
	for _, p := range paths {
		d := entries[p]
		if !valid(p) || d.info == nil {
			return TreeFingerprint{}, ErrRecovery
		}
		clear(hdr[:])
		binary.BigEndian.PutUint16(hdr[1:3], uint16(len(p)))
		if d.info.IsDir() {
			hdr[0] = KindDirectory
		} else if d.info.Mode().IsRegular() {
			hdr[0] = KindFile
			if d.size > ^uint64(0)-r.Bytes {
				return TreeFingerprint{}, ErrRecovery
			}
			r.Bytes += d.size
			binary.BigEndian.PutUint64(hdr[3:11], d.size)
		} else {
			return TreeFingerprint{}, ErrRecovery
		}
		h.Write(hdr[:])
		h.Write([]byte(p))
		if hdr[0] == KindFile {
			h.Write(d.digest[:])
		}
		r.Entries++
	}
	copy(r.Digest[:], h.Sum(nil))
	return r, nil
}

const preparedBytes = 100

func encodePrepared(i recoveryIntent, fp TreeFingerprint) []byte {
	b := make([]byte, 68)
	copy(b, "GVP1")
	copy(b[4:20], i.ID[:])
	binary.BigEndian.PutUint64(b[20:28], fp.Entries)
	binary.BigEndian.PutUint64(b[28:36], fp.Bytes)
	copy(b[36:68], fp.Digest[:])
	h := sha256.New()
	h.Write(i.encode())
	h.Write(b)
	return append(b, h.Sum(nil)...)
}
func decodePrepared(b []byte, i recoveryIntent) (TreeFingerprint, error) {
	var fp TreeFingerprint
	if len(b) != preparedBytes || string(b[:4]) != "GVP1" || !bytes.Equal(b[4:20], i.ID[:]) {
		return fp, ErrRecovery
	}
	fp.Entries = binary.BigEndian.Uint64(b[20:28])
	fp.Bytes = binary.BigEndian.Uint64(b[28:36])
	copy(fp.Digest[:], b[36:68])
	if fp.Entries > MaxEntriesLab || fp.Bytes > i.Charge || !bytes.Equal(b, encodePrepared(i, fp)) {
		return TreeFingerprint{}, ErrRecovery
	}
	return fp, nil
}
func (s *RecoverySession) prepare(i recoveryIntent, fp TreeFingerprint) error {
	return s.appendPrepared(i, fp, encodePrepared(i, fp))
}
func (s *RecoverySession) appendPrepared(i recoveryIntent, fp TreeFingerprint, b []byte) error {
	old, _, _, prep, found, e := s.readReceipt()
	if e != nil || !found || prep || old != i || fp.Bytes > i.Charge {
		return ErrRecovery
	}
	f, e := s.root.OpenFile(s.receipt, os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	n, e := f.Write(b)
	if n != len(b) && e == nil {
		e = io.ErrShortWrite
	}
	return errors.Join(e, f.Sync(), f.Close())
}

// readTreeFingerprint uses bounded inventory and streaming readback. The parent
// is private and stable. No trust in a hostile filesystem or concurrent writer.
func readTreeFingerprint(ctx context.Context, parent *os.Root, dest string, expected TreeFingerprint) (TreeFingerprint, error) {
	return readTreeFingerprintWithRules(ctx, parent, dest, expected, validPath, fold)
}
func readTreeFingerprintWithRules(ctx context.Context, parent *os.Root, dest string, expected TreeFingerprint, valid func(string) bool, key func(string) string) (TreeFingerprint, error) {
	var zero TreeFingerprint
	if ctx == nil || expected.Entries > MaxEntriesLab {
		return zero, ErrRecovery
	}
	if e := ctx.Err(); e != nil {
		return zero, e
	}
	before, e := parent.Lstat(dest)
	if e != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return zero, ErrRecovery
	}
	root, e := parent.OpenRoot(dest)
	if e != nil {
		return zero, e
	}
	defer root.Close()
	observed, e := root.Stat(".")
	if e != nil || !os.SameFile(before, observed) {
		return zero, ErrRecovery
	}
	entries := make(map[string]diskEntry)
	seen := make(map[string]bool)
	var total uint64
	buf := make([]byte, 128<<10)
	defer clear(buf)
	var walk func(string) error
	walk = func(dir string) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		f, e := root.Open(filepath.FromSlash(dir))
		if e != nil {
			return e
		}
		items, re := f.ReadDir(int(expected.Entries) - len(entries) + 1)
		ce := f.Close()
		if (re != nil && re != io.EOF) || ce != nil || uint64(len(items)) > expected.Entries-uint64(len(entries)) {
			return ErrRecovery
		}
		for _, item := range items {
			if e := ctx.Err(); e != nil {
				return e
			}
			p := item.Name()
			if dir != "." {
				p = dir + "/" + p
			}
			if !valid(p) || seen[key(p)] || uint64(len(entries)) >= expected.Entries {
				return ErrRecovery
			}
			seen[key(p)] = true
			i, e := root.Lstat(filepath.FromSlash(p))
			if e != nil || i.Mode()&os.ModeSymlink != 0 {
				return ErrRecovery
			}
			d := diskEntry{info: i}
			if i.IsDir() {
				entries[p] = d
				if e = walk(p); e != nil {
					return e
				}
				continue
			}
			if !i.Mode().IsRegular() || i.Size() < 0 || uint64(i.Size()) > expected.Bytes-total {
				return ErrRecovery
			}
			d.size = uint64(i.Size())
			f, e := root.Open(filepath.FromSlash(p))
			if e != nil {
				return e
			}
			actual, e := f.Stat()
			if e != nil || !os.SameFile(actual, i) || !actual.Mode().IsRegular() {
				f.Close()
				return ErrRecovery
			}
			h := sha256.New()
			var n uint64
			for {
				if e = ctx.Err(); e != nil {
					break
				}
				var k int
				k, e = f.Read(buf)
				n += uint64(k)
				if n > d.size {
					e = ErrRecovery
					break
				}
				h.Write(buf[:k])
				if e == io.EOF {
					e = nil
					break
				}
				if e != nil {
					break
				}
				if k == 0 {
					e = io.ErrNoProgress
					break
				}
			}
			ce = f.Close()
			after, se := root.Lstat(filepath.FromSlash(p))
			if e != nil || ce != nil || se != nil || !os.SameFile(after, i) || after.Size() != i.Size() || !after.ModTime().Equal(i.ModTime()) || n != d.size {
				return ErrRecovery
			}
			copy(d.digest[:], h.Sum(nil))
			entries[p] = d
			total += n
		}
		return nil
	}
	if e = walk("."); e != nil {
		return zero, e
	}
	after, e := parent.Lstat(dest)
	if e != nil || !os.SameFile(before, after) {
		return zero, ErrRecovery
	}
	return fingerprintEntriesWithRules(entries, valid)
}

// ReconcilePublished preserves the destination and clears only accounting after
// an explicit owner decision and a complete matching bounded logical readback.
// Not a signature check, ownership proof against a hostile writer, or fsync
// guarantee for content modified outside the lab.
func (s *RecoverySession) ReconcilePublished(ctx context.Context, id resource.JournalID, ownerVerified bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stagePrefix != ".eva-monolith-" || !ownerVerified || ctx == nil {
		return ErrRecovery
	}
	st, e := s.status()
	if e != nil || !st.IntentPresent || st.ID != id || st.StagePresent || !st.DestinationPresent || !st.Prepared || st.State == resource.OperationAbsent {
		return errors.Join(ErrRecovery, e)
	}
	fp, e := readTreeFingerprint(ctx, s.root, st.Destination, st.Fingerprint)
	if e != nil || fp != st.Fingerprint {
		return errors.Join(ErrRecovery, e)
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	return s.clearAccounting(st)
}
