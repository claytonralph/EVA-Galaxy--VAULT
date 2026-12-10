//go:build go1.27 && windows

package nexus2

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// A directory opened by os.Root may have only a relative display name and may
// have been opened with NtCreateFile, rather than CreateFile. Resolve the path
// from the live handle, not os.File.Name or the working directory.
func flushDirectoryPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 32768)
	n, e := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if e != nil {
		return "", fmt.Errorf("directory final path: %w", e)
	}
	if n == 0 || n >= uint32(len(buf)) {
		return "", fmt.Errorf("directory final path length: %w", ErrStage)
	}
	p := windows.UTF16ToString(buf[:n])
	if !strings.HasPrefix(p, `\\?\`) {
		return "", fmt.Errorf("directory final path namespace: %w", ErrStage)
	}
	absolute := strings.TrimPrefix(p, `\\?\`)
	canonical, e := extendedLocalPath(absolute)
	if e != nil || canonical != p {
		return "", fmt.Errorf("directory final path not local: %w", ErrStage)
	}
	drive, e := windows.UTF16PtrFromString(absolute[:2] + `\`)
	if e != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return "", fmt.Errorf("directory flush requires a fixed local drive: %w", ErrStage)
	}
	return p, nil
}

func sameFlushDirectory(a, b winSourceStamp) bool {
	return a.dir() && b.dir() && a.volume == b.volume && a.indexHigh == b.indexHigh && a.indexLow == b.indexLow && a.creation == b.creation
}

// RC2's ReOpenFile request was denied on a real Windows 11 NTFS host. Open the
// resolved directory directly with the rights required by FlushFileBuffers.
// No create, truncate or mutation occurs before identity verification. The
// original handle remains live and the write handle denies delete sharing.
// This remains an NTFS laboratory candidate, not a guarantee of POSIX-style
// namespace durability. Any failed admission, identity check or flush fails
// closed. The existing exclusively-controlled parent assumption still applies.
func syncOpenedDirectory(d *os.File) (err error) {
	defer func() { err = errors.Join(err, d.Close()) }()
	original := windows.Handle(d.Fd())
	before, e := winSourceIdentity(original)
	if e != nil || !before.dir() {
		return fmt.Errorf("directory flush admission: %w: %v", ErrStage, e)
	}
	var fs [32]uint16
	if e = windows.GetVolumeInformationByHandle(original, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); e != nil || windows.UTF16ToString(fs[:]) != "NTFS" {
		return fmt.Errorf("directory flush requires NTFS: %w: %v", ErrStage, e)
	}
	p, e := flushDirectoryPath(original)
	if e != nil {
		return e
	}
	u, e := windows.UTF16PtrFromString(p)
	if e != nil {
		return e
	}
	const flags = windows.FILE_FLAG_BACKUP_SEMANTICS | windows.FILE_FLAG_OPEN_REPARSE_POINT
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	h, e := windows.CreateFile(u, windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES, share, nil, windows.OPEN_EXISTING, flags, 0)
	if e != nil {
		return fmt.Errorf("directory CreateFile (write + read attributes): %w", e)
	}
	defer func() { err = errors.Join(err, windows.CloseHandle(h)) }()
	after, e := winSourceIdentity(h)
	if e != nil || !sameFlushDirectory(before, after) {
		return fmt.Errorf("directory flush identity: %w: %v", ErrStage, e)
	}
	if e = windows.FlushFileBuffers(h); e != nil {
		return fmt.Errorf("directory FlushFileBuffers: %w", e)
	}
	return nil
}
