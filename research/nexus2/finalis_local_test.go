//go:build go1.27 && nx2portable && finalis_lab && (linux || darwin || windows)

package nexus2

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestFinalisLocalExclusivePublication(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "identity.egvi")
	a := bytes.Repeat([]byte{0xa1}, 116)
	b := bytes.Repeat([]byte{0xb2}, 116)
	var wg sync.WaitGroup
	wg.Add(2)
	res := make(chan error, 2)
	for _, raw := range [][]byte{a, b} {
		go func() { defer wg.Done(); res <- PublishFinalisLocal(dest, raw) }()
	}
	wg.Wait()
	close(res)
	n := 0
	for e := range res {
		if e == nil {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expected one successful publication, got %d", n)
	}
	got, e := os.ReadFile(dest)
	if e != nil || (!bytes.Equal(got, a) && !bytes.Equal(got, b)) {
		t.Fatal("invalid published bytes", e)
	}
	if PublishFinalisLocal(dest, []byte("replacement")) == nil {
		t.Fatal("overwrite accepted")
	}
	after, e := os.ReadFile(dest)
	if e != nil || !bytes.Equal(got, after) {
		t.Fatal("original changed", e)
	}
	ents, e := os.ReadDir(dir)
	if e != nil || len(ents) != 1 {
		t.Fatal("unexpected residue", e, ents)
	}
}
