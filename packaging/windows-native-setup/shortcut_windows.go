//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

type guid struct {
	a    uint32
	b, c uint16
	d    [8]byte
}

var localAppData = guid{0xf1b32785, 0x6fba, 0x4fcf, [8]byte{0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91}}
var desktopFolder = guid{0xb4bfcc3a, 0xdb2c, 0x424c, [8]byte{0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41}}
var programsFolder = guid{0xa77f5d77, 0x2e2b, 0x44c3, [8]byte{0xa6, 0xa2, 0xab, 0xa6, 0x01, 0x05, 0x4a, 0x51}}
var shell = syscall.NewLazyDLL("shell32.dll")
var ole = syscall.NewLazyDLL("ole32.dll")

func ptr(p unsafe.Pointer) uintptr { return uintptr(p) }
func wide(s string) *uint16 {
	p, e := syscall.UTF16PtrFromString(s)
	if e != nil {
		panic(e)
	}
	return p
}

var textMu sync.Mutex
var retainedText []*uint16

func w(s string) uintptr {
	p := wide(s)
	textMu.Lock()
	retainedText = append(retainedText, p)
	textMu.Unlock()
	return ptr(unsafe.Pointer(p))
}
func hr(r uintptr) error {
	if int32(r) < 0 {
		return fmt.Errorf("Windows HRESULT 0x%08x", uint32(r))
	}
	return nil
}
func knownFolder(g guid) (string, error) {
	var p *uint16
	var pin runtime.Pinner
	pin.Pin(&g)
	pin.Pin(&p)
	defer pin.Unpin()
	r, _, _ := shell.NewProc("SHGetKnownFolderPath").Call(ptr(unsafe.Pointer(&g)), 0, 0, ptr(unsafe.Pointer(&p)))
	if e := hr(r); e != nil {
		return "", e
	}
	defer ole.NewProc("CoTaskMemFree").Call(ptr(unsafe.Pointer(p)))
	var a []uint16
	for i := 0; i < 32768; i++ {
		v := *(*uint16)(unsafe.Add(unsafe.Pointer(p), i*2))
		if v == 0 {
			break
		}
		a = append(a, v)
	}
	return syscall.UTF16ToString(a), nil
}
func method(p uintptr, i int, args ...uintptr) uintptr {
	vt := *(*uintptr)(unsafe.Pointer(p))
	f := *(*uintptr)(unsafe.Pointer(vt + uintptr(i)*unsafe.Sizeof(p)))
	r, _, _ := syscall.SyscallN(f, append([]uintptr{p}, args...)...)
	return r
}
func createShortcut(name, root string) error {
	if _, e := os.Lstat(name); e == nil {
		return nil
	} else if !os.IsNotExist(e) {
		return e
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	r, _, _ := ole.NewProc("CoInitializeEx").Call(0, 2)
	if e := hr(r); e != nil {
		return e
	}
	defer ole.NewProc("CoUninitialize").Call()
	cl := guid{0x00021401, 0, 0, [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	iid := guid{0x000214f9, 0, 0, [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	persist := guid{0x0000010b, 0, 0, [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	var l, p uintptr
	var pin runtime.Pinner
	pin.Pin(&cl)
	pin.Pin(&iid)
	pin.Pin(&persist)
	pin.Pin(&l)
	pin.Pin(&p)
	defer pin.Unpin()
	r, _, _ = ole.NewProc("CoCreateInstance").Call(ptr(unsafe.Pointer(&cl)), 0, 1, ptr(unsafe.Pointer(&iid)), ptr(unsafe.Pointer(&l)))
	if e := hr(r); e != nil {
		return e
	}
	defer method(l, 2)
	if e := hr(method(l, 20, w(filepath.Join(root, "VAULT.exe")))); e != nil {
		return e
	}
	if e := hr(method(l, 9, w(root))); e != nil {
		return e
	}
	if e := hr(method(l, 7, w("EVA-GALAXY VAULT 2.0"))); e != nil {
		return e
	}
	if e := hr(method(l, 17, w(filepath.Join(root, "branding", "vault.ico")), 0)); e != nil {
		return e
	}
	if e := hr(method(l, 0, ptr(unsafe.Pointer(&persist)), ptr(unsafe.Pointer(&p)))); e != nil {
		return e
	}
	defer method(p, 2)
	return hr(method(p, 6, w(name), 1))
}
