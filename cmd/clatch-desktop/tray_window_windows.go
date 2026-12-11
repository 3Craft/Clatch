//go:build windows && (amd64 || arm64)

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

type desktopTray interface {
	add(hwnd, icon uintptr) bool
	remove()
	event(wParam, lParam uintptr) int
	menu(hwnd uintptr, busy, paused bool) int
}

func (d *desktop) initTray() {
	if d.tray == nil {
		d.tray = &trayIcon{}
	}
	name, _ := windows.UTF16PtrFromString("TaskbarCreated")
	d.taskbarCreated, _, _ = uiUser.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(name)))
	allowTrayMessage(d.hwnd, d.taskbarCreated)
	allowTrayMessage(d.hwnd, wmTray)
	d.tray.add(d.hwnd, d.icons[0])
}

// Keep a reachable way back to the window if Explorer has lost the icon.
func (d *desktop) hideToTray() bool {
	if d.tray == nil || !d.tray.add(d.hwnd, d.icons[0]) {
		return false
	}
	d.hiddenToTray = true
	uiUser.NewProc("ShowWindow").Call(d.hwnd, windows.SW_HIDE)
	return true
}

func (d *desktop) restoreFromTray() {
	d.hiddenToTray = false
	cmd := uintptr(windows.SW_SHOW)
	if iconic, _, _ := uiUser.NewProc("IsIconic").Call(d.hwnd); iconic != 0 {
		cmd = windows.SW_RESTORE
	}
	uiUser.NewProc("ShowWindow").Call(d.hwnd, cmd)
	focus := d.hwnd
	if enabled, _, _ := uiUser.NewProc("IsWindowEnabled").Call(d.hwnd); enabled == 0 {
		focus, _, _ = uiUser.NewProc("GetLastActivePopup").Call(d.hwnd)
	}
	uiUser.NewProc("SetForegroundWindow").Call(focus)
}

func (d *desktop) trayCallback(w, l uintptr) {
	if d.tray == nil || d.trayMenuOpen {
		return
	}
	action := d.tray.event(w, l)
	if action == trayMenu {
		enabled, _, _ := uiUser.NewProc("IsWindowEnabled").Call(d.hwnd)
		if enabled == 0 {
			d.restoreFromTray() // Bring the pending confirmation to the front.
			return
		}
		d.trayMenuOpen = true
		action = d.tray.menu(d.hwnd, d.busy, d.pauseCancel != nil)
		d.trayMenuOpen = false
	}
	switch action {
	case trayShow:
		d.restoreFromTray()
	case trayPause:
		if !d.busy {
			d.restoreFromTray()
			d.click(idPause)
		}
	case trayWhitelist:
		if !d.busy && d.pauseCancel == nil {
			d.restoreFromTray()
			uiUser.NewProc("SetFocus").Call(controlHandle(d.hwnd, idQuery))
		}
	case trayQuit:
		if !d.busy {
			uiEnd.Call(d.hwnd, 0)
		}
	}
}
