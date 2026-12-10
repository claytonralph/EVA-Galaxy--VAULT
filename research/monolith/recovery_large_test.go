package monolith

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestRecoveryActualGiB(t *testing.T) {
	if testing.Short() || !nativePublishSupported {
		t.Skip("actual disk recovery fixture")
	}
	p, s := recoveryFixture(t)
	const count = 1033
	plainData := bytes.Repeat([]byte{0x42}, MaxLogicalChunk)
	plain := data(DataRaw, plainData, uint32(len(plainData)))
	h := sha256.New()
	for i := 0; i < count; i++ {
		h.Write(plainData)
	}
	var d [32]byte
	copy(d[:], h.Sum(nil))
	a := testAEAD(t)
	hh := sha256.Sum256([]byte("recovery lab synthetic fixture"))
	g := &logicalGenerator{a: a, h: hh, count: count, plain: plain, digest: d}
	n := uint64(count) * uint64(len(plainData))
	wire := uint64(len(entry(KindFile, "large.bin", n))+len(endFile(nil))+len(endArchive(1, 1, n))) + uint64(count)*uint64(len(plain)) + uint64(count+3)*(PrefixSize+TagSize)
	renamed := false
	ops := publicationOps{func(f *os.File, a, b string) error { e := nativeRenameExclusive(f, a, b); renamed = e == nil; return e }, func(f *os.File) error {
		if renamed {
			return errors.New("synthetic post-rename sync failure")
		}
		return f.Sync()
	}}
	res, e := s.publish(context.Background(), resource.JournalID{1}, n+(32<<20), "restored", g, hh, Limits{count + 3, wire}, LogicalLimits{1, n, n}, func(i uint64, aad, ct []byte) ([]byte, error) { return a.Open(nil, nonce(i), ct, aad) }, nil, ops)
	if e == nil || !res.Published || !res.Retained {
		t.Fatal(res, e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = OpenRecoverySession(p)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	st, e := s.Status()
	if e != nil || !st.Prepared || st.Fingerprint.Bytes != n || st.Fingerprint.Entries != 1 || st.State != resource.OperationRetained {
		t.Fatal(st, e)
	}
	if e = s.ReconcilePublished(context.Background(), st.ID, true); e != nil {
		t.Fatal(e)
	}
	st, e = s.Status()
	if e != nil || st.IntentPresent || st.Accounting.DiskBytes != 0 {
		t.Fatal(st, e)
	}
	info, e := os.Stat(filepath.Join(p, "restored", "large.bin"))
	if e != nil || uint64(info.Size()) != n {
		t.Fatal(info, e)
	}
	t.Logf("verified and reconciled %d published bytes after reopening; %d authenticated wire bytes", n, wire)
}
