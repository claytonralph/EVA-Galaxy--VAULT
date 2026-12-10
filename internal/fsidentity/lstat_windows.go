//go:build windows

package fsidentity

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
)

// Capture the file ID eagerly on an attribute-only handle. Go's path-based
// Lstat can defer the ID lookup to a zero-share reopen conflicting with a pin.
func Lstat(path string) (os.FileInfo, error) {
	abs, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	v := filepath.VolumeName(abs)
	if len(v) != 2 || v[1] != ':' || strings.Contains(abs[2:], ":") {
		return nil, os.ErrInvalid
	}
	u, e := windows.UTF16PtrFromString(`\\?\` + abs)
	if e != nil {
		return nil, e
	}
	h, e := windows.CreateFile(u, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, &os.PathError{Op: "identity", Path: path, Err: e}
	}
	var info windows.ByHandleFileInformation
	if e = windows.GetFileInformationByHandle(h, &info); e != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_OFFLINE) != 0 {
		windows.CloseHandle(h)
		if e != nil {
			return nil, e
		}
		return nil, os.ErrInvalid
	}
	f := os.NewFile(uintptr(h), path)
	if f == nil {
		windows.CloseHandle(h)
		return nil, os.ErrInvalid
	}
	defer f.Close()
	return f.Stat()
}
