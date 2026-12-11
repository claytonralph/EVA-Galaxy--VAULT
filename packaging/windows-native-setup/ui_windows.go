//go:build windows

package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

var user = syscall.NewLazyDLL("user32.dll")
var kernel = syscall.NewLazyDLL("kernel32.dll")
var gdi = syscall.NewLazyDLL("gdi32.dll")

func call(d *syscall.LazyDLL, n string, a ...uintptr) uintptr {
	r, _, _ := d.NewProc(n).Call(a...)
	return r
}
func u(n string, a ...uintptr) uintptr { return call(user, n, a...) }
func msgBox(h uintptr, title, text string, flags uintptr) {
	u("MessageBoxW", h, w(text), w(title), flags)
}

const (
	wmCommand = 0x111
	wmClose   = 0x10
	wmDestroy = 2
	wmApp     = 0x8000
	wmSetFont = 0x30
	wsChild   = 0x40000000
	wsVisible = 0x10000000
	wsTabstop = 0x10000
)

type wndClass struct {
	size, style                uint32
	proc                       uintptr
	clsExtra, wndExtra         int32
	instance, icon, cursor, bg uintptr
	menu, class                *uint16
	iconSmall                  uintptr
}
type point struct{ x, y int32 }
type msg struct {
	hwnd           uintptr
	message        uint32
	wparam, lparam uintptr
	time           uint32
	pt             point
	private        uint32
}
type update struct {
	s          string
	p          int
	done, hide bool
	err        error
	notice     string
}

var mu sync.Mutex
var pending []update
var hwnd, titleLabel, statusLabel, progressBar, installButton, cancelButton, launchButton uintptr
var root string
var busy, success bool

func post(v update) {
	mu.Lock()
	pending = append(pending, v)
	mu.Unlock()
	u("PostMessageW", hwnd, wmApp, 0, 0)
}
func launchStarted()         { post(update{hide: true}) }
func status(s string, p int) { post(update{s: s, p: p}) }
func begin() {
	busy = true
	u("EnableWindow", installButton, 0)
	u("EnableWindow", cancelButton, 0)
	go func() { n, e := perform(root, status); post(update{done: true, notice: n, err: e}) }()
}
func launchApp() {
	c := exec.Command(filepath.Join(root, "VAULT.exe"))
	c.Dir = root
	if e := c.Start(); e != nil {
		msgBox(hwnd, "VAULT startup", e.Error(), 0x10)
		return
	}
	_ = c.Process.Release()
	u("DestroyWindow", hwnd)
}
func proc(h, m, wp, lp uintptr) uintptr {
	switch m {
	case wmCommand:
		switch wp & 0xffff {
		case 100:
			if !busy && !success {
				begin()
			}
		case 101:
			if !busy {
				u("DestroyWindow", h)
			}
		case 102:
			if success {
				launchApp()
			}
		}
		return 0
	case wmClose:
		if !busy {
			u("DestroyWindow", h)
		}
		return 0
	case wmDestroy:
		u("PostQuitMessage", 0)
		return 0
	case wmApp:
		mu.Lock()
		v := pending
		pending = nil
		mu.Unlock()
		for _, x := range v {
			if x.hide {
				u("ShowWindow", h, 0)
				continue
			}
			if x.done {
				busy = false
				if x.err != nil {
					u("ShowWindow", h, 5)
					u("SetWindowTextW", statusLabel, w("Operation stopped. See the error message."))
					msgBox(h, "EVA-GALAXY VAULT", x.err.Error(), 0x10)
					u("EnableWindow", cancelButton, 1)
					u("SetWindowTextW", cancelButton, w("Close"))
					if !setupMode {
						u("DestroyWindow", h)
					}
					continue
				}
				if !setupMode {
					u("DestroyWindow", h)
					continue
				}
				success = true
				u("SendMessageW", progressBar, 0x402, 100, 0)
				u("SetWindowTextW", statusLabel, w("Installation complete. VAULT is ready to open."))
				u("ShowWindow", installButton, 0)
				u("ShowWindow", launchButton, 5)
				u("EnableWindow", launchButton, 1)
				u("EnableWindow", cancelButton, 1)
				u("SetWindowTextW", cancelButton, w("Close"))
				if x.notice != "" {
					msgBox(h, "Installation complete", "VAULT was installed, but some shortcuts could not be created:"+x.notice, 0x30)
				}
				continue
			}
			if x.s != "" {
				u("SetWindowTextW", statusLabel, w(x.s))
				if x.p > 0 {
					u("SendMessageW", progressBar, 0x402, uintptr(x.p), 0)
				}
			}
		}
		return 0
	}
	return u("DefWindowProcW", h, m, wp, lp)
}
func control(class, text string, x, y, ww, hh int, style uintptr, id uintptr, instance, font uintptr) uintptr {
	h := u("CreateWindowExW", 0, w(class), w(text), style, uintptr(x), uintptr(y), uintptr(ww), uintptr(hh), hwnd, id, instance, 0)
	if h != 0 {
		u("SendMessageW", h, wmSetFont, font, 1)
	}
	return h
}
func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var e error
	root, e = targetDir()
	if e != nil {
		msgBox(0, "VAULT", e.Error(), 0x10)
		return
	}
	call(syscall.NewLazyDLL("comctl32.dll"), "InitCommonControls")
	instance := call(kernel, "GetModuleHandleW", 0)
	class := wide("EVAGalaxyVaultInstaller2")
	wc := wndClass{size: uint32(unsafe.Sizeof(wndClass{})), proc: syscall.NewCallback(proc), instance: instance, cursor: u("LoadCursorW", 0, 32512), bg: 16 + 1, class: class}
	var pin runtime.Pinner
	pin.Pin(&wc)
	defer pin.Unpin()
	if u("RegisterClassExW", uintptr(unsafe.Pointer(&wc))) == 0 {
		msgBox(0, "VAULT", "Cannot register setup window.", 0x10)
		return
	}
	windowTitle := "EVA-GALAXY VAULT 2.0 | Setup"
	if !setupMode {
		windowTitle = "EVA-GALAXY VAULT 2.0 | Starting"
	}
	hwnd = u("CreateWindowExW", 0, w("EVAGalaxyVaultInstaller2"), w(windowTitle), 0x00ca0000, 0x80000000, 0x80000000, 650, 375, 0, 0, instance, 0)
	if hwnd == 0 {
		msgBox(0, "VAULT", "Cannot create setup window.", 0x10)
		return
	}
	font := call(gdi, "GetStockObject", 17)
	big := call(gdi, "CreateFontW", uintptr(uint32(0xffffffdf)), 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, w("Segoe UI"))
	if big == 0 {
		big = font
	}
	titleLabel = control("STATIC", "EVA-GALAXY VAULT 2.0", 28, 20, 580, 46, wsChild|wsVisible, 0, instance, big)
	subtitle := "VTM Labs  |  Open-source encryption and secure archives"
	control("STATIC", subtitle, 30, 74, 580, 25, wsChild|wsVisible, 0, instance, font)
	description := "Install VAULT for your Windows account. No administrator access needed."
	if !setupMode {
		description = "Verifying the application before opening the desktop interface."
	}
	control("STATIC", description, 30, 110, 580, 34, wsChild|wsVisible, 0, instance, font)
	if setupMode {
		control("STATIC", "Installation folder:", 30, 148, 580, 22, wsChild|wsVisible, 0, instance, font)
		control("STATIC", root, 30, 170, 580, 45, wsChild|wsVisible, 0, instance, font)
	}
	s := "Ready to install."
	if !setupMode {
		s = "Starting..."
	}
	statusLabel = control("STATIC", s, 30, 220, 580, 28, wsChild|wsVisible, 0, instance, font)
	progressBar = control("msctls_progress32", "", 30, 252, 580, 20, wsChild|wsVisible, 0, instance, font)
	installButton = control("BUTTON", "Install", 380, 290, 110, 34, wsChild|wsVisible|wsTabstop|1, 100, instance, font)
	cancelButton = control("BUTTON", "Cancel", 500, 290, 110, 34, wsChild|wsVisible|wsTabstop, 101, instance, font)
	launchButton = control("BUTTON", "Open VAULT", 380, 290, 110, 34, wsChild|wsTabstop|1, 102, instance, font)
	if statusLabel == 0 || installButton == 0 || cancelButton == 0 || launchButton == 0 {
		msgBox(hwnd, "VAULT", "Cannot create setup controls.", 0x10)
		return
	}
	if !setupMode {
		u("ShowWindow", installButton, 0)
		u("ShowWindow", cancelButton, 0)
	}
	u("ShowWindow", hwnd, 5)
	u("UpdateWindow", hwnd)
	if !setupMode {
		begin()
	}
	var m msg
	pin.Pin(&m)
	for {
		r := u("GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		u("TranslateMessage", uintptr(unsafe.Pointer(&m)))
		u("DispatchMessageW", uintptr(unsafe.Pointer(&m)))
	}
	if big != font {
		call(gdi, "DeleteObject", big)
	}
}
