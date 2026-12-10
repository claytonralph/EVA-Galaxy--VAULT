//go:build windows

package winfs

import (
	"golang.org/x/sys/windows"
	"runtime"
	"unsafe"
)

// BasicInfo matches the 40-byte, 8-byte-aligned native FILE_BASIC_INFO.
type BasicInfo struct {
	Creation, Access, Write, Change uint64
	Attributes                      uint32
	_                               uint32
}

func Basic(h windows.Handle) (BasicInfo, error) {
	var b BasicInfo
	e := windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&b)), uint32(unsafe.Sizeof(b)))
	runtime.KeepAlive(&b)
	return b, e
}
func Streams(h windows.Handle) ([]byte, error) {
	words := make([]uint64, 8192)
	b := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), len(words)*8)
	e := windows.GetFileInformationByHandleEx(h, windows.FileStreamInfo, &b[0], uint32(len(b)))
	runtime.KeepAlive(words)
	return b, e
}
