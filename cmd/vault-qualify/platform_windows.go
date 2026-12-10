package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"runtime"
	"syscall"
)

func isReparse(st os.FileInfo) bool {
	v, ok := st.Sys().(*syscall.Win32FileAttributeData)
	return !ok || v.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
func nativeTarget() (string, string, error) {
	var p, n uint16
	if e := windows.IsWow64Process2(windows.CurrentProcess(), &p, &n); e != nil {
		return "", "", e
	}
	if p != 0 || runtime.GOARCH != "amd64" || n != 0x8664 {
		return "", "", fmt.Errorf("Windows native x64 required; process=%x native=%x", p, n)
	}
	return "Windows", "Windows-x64", nil
}
