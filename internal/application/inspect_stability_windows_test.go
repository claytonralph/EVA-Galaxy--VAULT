//go:build windows

package application

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func winInspectionFixture(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "public fixture.txt")
	if err := os.WriteFile(p, []byte("public fixture A"), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWindowsInspectionSharing(t *testing.T) {
	p := winInspectionFixture(t)
	got, err := InspectStableFile(context.Background(), p, 64, func(r io.Reader, _ int64) (string, error) {
		data, err := io.ReadAll(r)
		if err != nil {
			return "", err
		}
		u, err := windows.UTF16PtrFromString(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, access := range []uint32{windows.GENERIC_WRITE, windows.DELETE} {
			h, e := windows.CreateFile(u, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
			if e == nil {
				windows.CloseHandle(h)
				t.Fatalf("admitted concurrent access %#x", access)
			}
			if !errors.Is(e, windows.ERROR_SHARING_VIOLATION) {
				t.Fatalf("unexpected access refusal: %v", e)
			}
		}
		if e := os.Rename(p, p+".renamed"); e == nil {
			t.Fatal("rename allowed while inspected")
		}
		return string(data), nil
	})
	if err != nil || got != "public fixture A" {
		t.Fatalf("stable read failed: %q %v", got, err)
	}
	if err := os.WriteFile(p, []byte("public fixture B"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsInspectionExistingWriter(t *testing.T) {
	p := winInspectionFixture(t)
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(u, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	calls := 0
	got, err := InspectStableFile(context.Background(), p, 64, func(r io.Reader, _ int64) (string, error) { calls++; return "unexpected", nil })
	if err == nil || got != "" || calls != 0 {
		t.Fatalf("writer admitted: %q %v %d", got, err, calls)
	}
}

func TestWindowsInspectionRefusesAliases(t *testing.T) {
	p := winInspectionFixture(t)
	for _, path := range []string{p + ":extra", p + ".", p + " ", p + `\`, `\\.\PhysicalDrive0`, `\\?\` + p, `\\server\share\archive`, `C:relative`, `NUL`, `COM1.txt`} {
		if _, err := windowsInspectionPath(path); err == nil {
			t.Errorf("path accepted: %q", path)
		}
	}
	alias := p + ".hardlink"
	if err := os.Link(p, alias); err != nil {
		t.Fatal(err)
	}
	calls := 0
	got, err := InspectStableFile(context.Background(), p, 64, func(r io.Reader, _ int64) (string, error) { calls++; return "unexpected", nil })
	if err == nil || got != "" || calls != 0 {
		t.Fatal("hard-linked leaf admitted", got, err, calls)
	}
}

func TestWindowsInspectionMetadataChange(t *testing.T) {
	p := winInspectionFixture(t)
	before, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	got, err := InspectStableFile(context.Background(), p, 64, func(r io.Reader, _ int64) (string, error) {
		b, e := io.ReadAll(r)
		if e != nil {
			return "", e
		}
		// Metadata-only writers may not be excluded by ordinary sharing flags.
		e = os.Chtimes(p, before.ModTime(), before.ModTime().Add(-time.Hour))
		if e == nil {
			changed = true
		} else if !errors.Is(e, windows.ERROR_SHARING_VIOLATION) && !errors.Is(e, os.ErrPermission) {
			t.Fatal(e)
		}
		return string(b), nil
	})
	if changed {
		if err == nil || got != "" {
			t.Fatal("metadata mutation admitted", got, err)
		}
	} else if err != nil || got != "public fixture A" {
		t.Fatal("unchanged inspection rejected", got, err)
	}
}

func TestWindowsInspectionReparseLeaf(t *testing.T) {
	p := winInspectionFixture(t)
	alias := p + ".symlink"
	if err := os.Symlink(p, alias); err != nil {
		t.Skipf("symlink creation unavailable on host: %v", err)
	}
	calls := 0
	got, err := InspectStableFile(context.Background(), alias, 64, func(r io.Reader, _ int64) (string, error) { calls++; return "unexpected", nil })
	if err == nil || got != "" || calls != 0 {
		t.Fatal("reparse leaf admitted", got, err, calls)
	}
}
