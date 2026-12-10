//go:build go1.27 && (linux || darwin)

package nexus2

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNX2ArchiveInputSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular.egvx")
	if e := os.WriteFile(regular, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link.egvx")
	if e := os.Symlink(regular, link); e != nil {
		t.Fatal(e)
	}
	fifo := filepath.Join(dir, "fifo.egvx")
	if e := unix.Mkfifo(fifo, 0600); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{link, fifo} {
		t.Run(filepath.Base(p), func(t *testing.T) {
			done := make(chan error, 1)
			go func() {
				_, e := ExtractFile(context.Background(), p, dir, "restored", make([]byte, SignerPublic), func(*Inspection) (Keys, error) { return Keys{}, errors.New("unexpected credential call") }, nil, Limits{}, nil)
				done <- e
			}()
			select {
			case e := <-done:
				if !errors.Is(e, ErrPublic) {
					t.Fatal(e)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("archive input blocked on special file")
			}
		})
	}
}
