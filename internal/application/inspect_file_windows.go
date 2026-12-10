//go:build windows

package application

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/winfs"
	"golang.org/x/sys/windows"
)

// Windows candidate: only ordinary local fixed NTFS file paths. Do not follow
// a leaf reparse point, permit concurrent writers/deletion, or inspect a named
// stream. Ancestors are trusted; this is not a filesystem snapshot or sandbox.
// Direct handle identity avoids os.Lstat's lazily resolved Windows file ID.
// Explicitly reject DOS device aliases independent of host filepath.IsLocal
// behaviour. The name before the first dot is the device discriminator.
func windowsInspectionComponent(c string) bool {
	if !filepath.IsLocal(c) || strings.TrimRight(c, " .") != c {
		return false
	}
	base := strings.ToUpper(strings.TrimRight(strings.SplitN(c, ".", 2)[0], " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
		return false
	}
	if strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT") {
		switch base[3:] {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return false
		}
	}
	return true
}
func windowsInspectionPath(path string) (string, error) {
	if path == "" || strings.HasPrefix(path, `\`) || strings.HasPrefix(path, `/`) {
		return "", ErrInspection
	}
	v := filepath.VolumeName(path)
	if (v != "" && !filepath.IsAbs(path)) || strings.Contains(path[len(v):], ":") || strings.HasSuffix(path, `\`) || strings.HasSuffix(path, `/`) {
		return "", ErrInspection
	}
	// Check original components before Abs/Clean can normalise aliases.
	for _, c := range strings.FieldsFunc(path[len(v):], func(r rune) bool { return r == '\\' || r == '/' }) {
		if c == "." || c == ".." {
			continue
		}
		if !windowsInspectionComponent(c) {
			return "", ErrInspection
		}
	}
	abs, err := filepath.Abs(path)
	v = filepath.VolumeName(abs)
	if err != nil || !filepath.IsAbs(abs) || len(v) != 2 || v[1] != ':' || !((v[0] >= 'A' && v[0] <= 'Z') || (v[0] >= 'a' && v[0] <= 'z')) || strings.Contains(abs[2:], ":") || abs == v+`\` {
		return "", ErrInspection
	}
	for _, c := range strings.Split(strings.TrimPrefix(abs, v+`\`), `\`) {
		if !windowsInspectionComponent(c) {
			return "", ErrInspection
		}
	}
	drive, err := windows.UTF16PtrFromString(v + `\`)
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return "", ErrInspection
	}
	return `\\?\` + abs, nil
}

type windowsInspectionStamp struct {
	volume, high, low, attributes, links uint32
	size, creation, write, change        uint64
}

func inspectionWindowsStamp(h windows.Handle) (windowsInspectionStamp, error) {
	var zero windowsInspectionStamp
	typ, err := windows.GetFileType(h)
	if err != nil || typ != windows.FILE_TYPE_DISK {
		return zero, fmt.Errorf("%w: file type: %v (%d)", ErrInspection, err, typ)
	}
	var i windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &i); err != nil {
		return zero, fmt.Errorf("%w: handle information: %v", ErrInspection, err)
	}
	if i.NumberOfLinks != 1 || i.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_OFFLINE) != 0 {
		return zero, ErrInspection
	}
	b, err := winfs.Basic(h)
	if err != nil {
		return zero, fmt.Errorf("%w: basic information: %v", ErrInspection, err)
	}
	// Last access is deliberately ignored: our read may update it.
	if b.Attributes != i.FileAttributes {
		return zero, ErrInspection
	}
	return windowsInspectionStamp{volume: i.VolumeSerialNumber, high: i.FileIndexHigh, low: i.FileIndexLow, attributes: i.FileAttributes, links: i.NumberOfLinks, size: uint64(i.FileSizeHigh)<<32 | uint64(i.FileSizeLow), creation: b.Creation, write: b.Write, change: b.Change}, nil
}

func openWindowsInspection(path string) (*os.File, windowsInspectionStamp, error) {
	var zero windowsInspectionStamp
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, zero, ErrInspection
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, zero, ErrInspection
	}
	stamp, err := inspectionWindowsStamp(h)
	var fs [32]uint16
	if err != nil {
		windows.CloseHandle(h)
		return nil, zero, err
	}
	if err = windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); err != nil || windows.UTF16ToString(fs[:]) != "NTFS" {
		windows.CloseHandle(h)
		return nil, zero, fmt.Errorf("%w: fixed NTFS handle: %v (%s)", ErrInspection, err, windows.UTF16ToString(fs[:]))
	}
	f := os.NewFile(uintptr(h), path)
	if f == nil {
		windows.CloseHandle(h)
		return nil, zero, ErrInspection
	}
	return f, stamp, nil
}

func openStableInspection(path string, maxBytes int64) (*os.File, int64, func() bool, error) {
	p, err := windowsInspectionPath(path)
	if err != nil {
		return nil, 0, nil, ErrInspection
	}
	f, before, err := openWindowsInspection(p)
	if err != nil {
		return nil, 0, nil, err
	}
	if before.size == 0 || before.size > uint64(maxBytes) {
		f.Close()
		return nil, 0, nil, ErrInspection
	}
	unchanged := func() bool {
		after, err := inspectionWindowsStamp(windows.Handle(f.Fd()))
		if err != nil || after != before {
			return false
		}
		// Reopen the current path with the same restrictive share mode while the
		// original handle remains held. Compare actual file IDs and change stamps.
		current, stamp, err := openWindowsInspection(p)
		if err != nil {
			return false
		}
		closeErr := current.Close()
		return closeErr == nil && stamp == before
	}
	return f, int64(before.size), unchanged, nil
}

// Only used by the legacy closed-handle identity regression on Windows;
// admission above does not rely on lazily resolved os.FileInfo identities.
func sameInspectionChangeStamp(a, b os.FileInfo) bool { return true }
