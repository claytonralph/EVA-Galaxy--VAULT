//go:build go1.27 && linux

package monolith

import (
	"bytes"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
	"os"
	"path/filepath"
	"testing"
)

func TestNX2AuthenticatedReceipt(t *testing.T) {
	parent := t.TempDir()
	sync := func(p string) error {
		f, e := os.Open(p)
		if e != nil {
			return e
		}
		defer f.Close()
		return f.Sync()
	}
	var key, wrong [32]byte
	key[0] = 1
	wrong[0] = 2
	s, e := OpenNX2RecoverySession(parent, sync, key)
	if e != nil {
		t.Fatal(e)
	}
	var id resource.JournalID
	id[0] = 1
	i := recoveryIntent{id, 4096, "restored"}
	if e = s.writeIntent(i); e != nil {
		t.Fatal(e)
	}
	var fp TreeFingerprint
	fp.Entries = 1
	fp.Bytes = 1
	fp.Digest[0] = 3
	var binding [32]byte
	binding[0] = 4
	b := s.sealReceipt(encodeNX2Prepared(i, fp, binding), "GVP3", s.intentRecord(i))
	if e = s.appendPrepared(i, fp, b); e != nil {
		t.Fatal(e)
	}
	got, gfp, gb, prepared, found, e := s.readReceipt()
	if e != nil || got != i || gfp != fp || gb != binding || !prepared || !found {
		t.Fatal(got, gfp, gb, e)
	}
	path := filepath.Join(parent, s.receipt)
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.HasPrefix(raw, []byte("GVR2")) {
		t.Fatal("legacy intent")
	}
	for idx := range raw {
		bad := append([]byte(nil), raw...)
		bad[idx] ^= 1
		if e = os.WriteFile(path, bad, 0600); e != nil {
			t.Fatal(e)
		}
		_, _, _, _, _, e = s.readReceipt()
		if e == nil {
			t.Fatalf("mutation accepted at %d", idx)
		}
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	// Old checksummed records must never be accepted by a keyed session.
	legacy := append(i.encode(), encodeNX2Prepared(i, fp, binding)...)
	if e = os.WriteFile(path, legacy, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, _, _, _, e = s.readReceipt(); e == nil {
		t.Fatal("legacy accepted")
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = OpenNX2RecoverySession(parent, sync, wrong)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, _, _, _, e = s.readReceipt(); e == nil {
		t.Fatal("wrong key accepted")
	}
	s.Close()
	other := t.TempDir()
	s, e = OpenNX2RecoverySession(other, sync, key)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = os.WriteFile(filepath.Join(other, s.receipt), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, _, _, _, e = s.readReceipt(); e == nil {
		t.Fatal("transplanted receipt accepted")
	}
}
