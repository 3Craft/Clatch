//go:build windows && (amd64 || arm64)

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmTray = 0x8002 // WM_APP + 2
	trayID = 1

	nimAdd        = 0
	nimModify     = 1
	nimDelete     = 2
	nimSetFocus   = 3
	nimSetVersion = 4
)

const (
	trayShow = iota + 1
	trayMenu
	trayQuit
	trayPause
	trayWhitelist
)

var (
	trayShell       = windows.NewLazySystemDLL("shell32.dll")
	shellNotifyIcon = trayShell.NewProc("Shell_NotifyIconW")
	shellIconRect   = trayShell.NewProc("Shell_NotifyIconGetRect")
)

// NOTIFYICONDATAW is pointer-aligned on both supported Windows architectures.
type notificationIconData struct {
	size                       uint32
	hwnd                       uintptr
	id, flags, callbackMessage uint32
	icon                       uintptr
	tip                        [128]uint16
	state, stateMask           uint32
	info                       [256]uint16
	version                    uint32
	infoTitle                  [64]uint16
	infoFlags                  uint32
	guid                       windows.GUID
	balloonIcon                uintptr
}

type trayIcon struct {
	hwnd uintptr // nonzero after NIM_ADD succeeds
	v4   bool
}

func trayData(hwnd uintptr) notificationIconData {
	return notificationIconData{size: uint32(unsafe.Sizeof(notificationIconData{})), hwnd: hwnd, id: trayID}
}

func (t *trayIcon) add(hwnd, icon uintptr) bool {
	if hwnd == 0 || icon == 0 {
		return false
	}
	data := trayData(hwnd)
	data.flags = 0x87 // NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP
	data.callbackMessage = wmTray
	data.icon = icon
	tip, _ := windows.UTF16FromString("Clatch")
	copy(data.tip[:], tip)
	if t.hwnd == hwnd {
		ok, _, _ := shellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&data)))
		if ok != 0 {
			return true
		}
		// Explorer may have restarted, losing the icon but keeping our HWND.
		*t = trayIcon{}
	}
	ok, _, _ := shellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&data)))
	if ok == 0 {
		return false
	}
	t.hwnd = hwnd
	data.version = 4 // NOTIFYICON_VERSION_4 adds keyboard activation and context menus.
	ok, _, _ = shellNotifyIcon.Call(nimSetVersion, uintptr(unsafe.Pointer(&data)))
	t.v4 = ok != 0
	return true
}

func (t *trayIcon) remove() {
	if t.hwnd != 0 {
		data := trayData(t.hwnd)
		shellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&data)))
		*t = trayIcon{}
	}
}

// Only let Explorer deliver the tray callback and its restart notification
// across the integrity boundary when the desktop window is elevated.
func allowTrayMessage(hwnd, msg uintptr) {
	if msg != 0 {
		uiUser.NewProc("ChangeWindowMessageFilterEx").Call(hwnd, msg, 1, 0) // MSGFLT_ALLOW
	}
}

func (t *trayIcon) event(w, l uintptr) int {
	if t.hwnd == 0 {
		return 0
	}
	if t.v4 {
		if uint16(l>>16) != trayID {
			return 0
		}
		switch uint16(l) {
		case 0x202, 0x400, 0x401: // WM_LBUTTONUP, NIN_SELECT, NIN_KEYSELECT
			return trayShow
		case 0x7b: // WM_CONTEXTMENU
			return trayMenu
		}
	} else if w == trayID {
		switch l {
		case 0x202: // WM_LBUTTONUP
			return trayShow
		case 0x205: // WM_RBUTTONUP
			return trayMenu
		}
	}
	return 0
}

func (t *trayIcon) menu(hwnd uintptr, busy, paused bool) int {
	menu, _, _ := uiUser.NewProc("CreatePopupMenu").Call()
	if menu == 0 {
		return 0
	}
	defer uiUser.NewProc("DestroyMenu").Call(menu)
	appendItem := uiUser.NewProc("AppendMenuW")
	open, _ := windows.UTF16PtrFromString(tr("&Open Clatch", "打开 Clatch(&O)"))
	exit, _ := windows.UTF16PtrFromString(tr("E&xit client", "退出客户端(&X)"))
	appendItem.Call(menu, 0, trayShow, uintptr(unsafe.Pointer(open)))
	var flags uintptr
	if busy {
		flags = 1 // MF_GRAYED
	}
	pauseTitle := tr("Pause protection…", "暂停防护…")
	if paused {
		pauseTitle = tr("Resume now", "立即恢复")
	}
	pauseText, _ := windows.UTF16PtrFromString(pauseTitle)
	whitelist, _ := windows.UTF16PtrFromString(tr("Manage whitelist…", "管理白名单…"))
	appendItem.Call(menu, flags, trayPause, uintptr(unsafe.Pointer(pauseText)))
	listFlags := flags
	if paused {
		listFlags = 1
	}
	appendItem.Call(menu, listFlags, trayWhitelist, uintptr(unsafe.Pointer(whitelist)))
	appendItem.Call(menu, 0x800, 0, 0)
	appendItem.Call(menu, flags, trayQuit, uintptr(unsafe.Pointer(exit)))
	uiUser.NewProc("SetMenuDefaultItem").Call(menu, trayShow, 0)

	// Anchor to the icon even when its menu was opened using the keyboard.
	id := struct {
		size uint32
		hwnd uintptr
		id   uint32
		guid windows.GUID
	}{hwnd: hwnd, id: trayID}
	id.size = uint32(unsafe.Sizeof(id))
	var rect uiRect32
	hr, _, _ := shellIconRect.Call(uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&rect)))
	point := uiPoint{rect.left, rect.top}
	if int32(hr) < 0 {
		uiUser.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&point)))
	}
	uiUser.NewProc("SetForegroundWindow").Call(hwnd)
	// TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN
	command, _, _ := uiUser.NewProc("TrackPopupMenuEx").Call(menu, 0x1a2, uintptr(point.x), uintptr(point.y), hwnd, 0)
	uiPost.Call(hwnd, 0, 0, 0) // WM_NULL lets a second tray menu dismiss normally.
	if command == 0 && t.hwnd != 0 {
		data := trayData(t.hwnd)
		shellNotifyIcon.Call(nimSetFocus, uintptr(unsafe.Pointer(&data)))
	}
	return int(command)
}
