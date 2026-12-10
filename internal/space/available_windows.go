package space

import (
	"syscall"
	"unsafe"
)

var getDiskFreeSpaceEx = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDiskFreeSpaceExW")

func availableBytes(parent string) (uint64, error) {
	p, err := syscall.UTF16PtrFromString(parent)
	if err != nil {
		return 0, ErrObservation
	}
	if err := getDiskFreeSpaceEx.Find(); err != nil {
		return 0, ErrObservation
	}
	var available uint64
	ok, _, _ := getDiskFreeSpaceEx.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&available)), 0, 0)
	if ok == 0 {
		return 0, ErrObservation
	}
	return available, nil
}
