//go:build windows && amd64

package winfs

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
	"unsafe"
)

func TestNativeMetadataABI(t *testing.T) {
	if unsafe.Sizeof(BasicInfo{}) != 40 || unsafe.Alignof(BasicInfo{}) != 8 || unsafe.Offsetof(BasicInfo{}.Attributes) != 32 {
		t.Fatal("FILE_BASIC_INFO ABI mismatch")
	}
	d := t.TempDir()
	p := filepath.Join(d, "public.txt")
	if e := os.WriteFile(p, []byte("public"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{d, p} {
		u, e := windows.UTF16PtrFromString(path)
		if e != nil {
			t.Fatal(e)
		}
		h, e := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if e != nil {
			t.Fatal(e)
		}
		for i := 0; i < 32; i++ {
			b, e := Basic(h)
			if e != nil || b.Creation == 0 || b.Write == 0 || b.Change == 0 {
				windows.CloseHandle(h)
				t.Fatal(path, b, e)
			}
		}
		if e := windows.CloseHandle(h); e != nil {
			t.Fatal(e)
		}
	}
}
