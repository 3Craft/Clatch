//go:build windows && (amd64 || arm64)

package wintray

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32         = windows.NewLazySystemDLL("shell32.dll")
	shellNotifyIcon = shell32.NewProc("Shell_NotifyIconW")
	shellIconRect   = shell32.NewProc("Shell_NotifyIconGetRect")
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

func createIcon(png []byte) (uintptr, error) {
	if len(png) == 0 {
		return 0, errors.New("missing notification icon")
	}
	getMetric := user32.NewProc("GetSystemMetrics")
	width, _, _ := getMetric.Call(49)  // SM_CXSMICON
	height, _, _ := getMetric.Call(50) // SM_CYSMICON
	icon, _, err := user32.NewProc("CreateIconFromResourceEx").Call(
		uintptr(unsafe.Pointer(&png[0])), uintptr(len(png)), 1, 0x00030000, width, height, 0)
	if icon == 0 {
		return 0, err
	}
	return icon, nil
}

func notifyIcon(hwnd, icon, command uintptr) bool {
	data := notificationIconData{
		size: uint32(unsafe.Sizeof(notificationIconData{})), hwnd: hwnd, id: trayID,
	}
	switch command {
	case nimAdd, nimModify:
		data.flags = 0x87 // NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP
		data.callbackMessage = wmTray
		data.icon = icon
		tip, _ := windows.UTF16FromString("Clatch")
		copy(data.tip[:], tip)
	case nimSetVersion:
		data.version = 4 // NOTIFYICON_VERSION_4
	}
	ok, _, _ := shellNotifyIcon.Call(command, uintptr(unsafe.Pointer(&data)))
	return ok != 0
}

type point struct{ x, y int32 }

func iconPosition(hwnd uintptr) point {
	// Anchor to the icon even when the menu was opened using the keyboard.
	id := struct {
		size uint32
		hwnd uintptr
		id   uint32
		guid windows.GUID
	}{hwnd: hwnd, id: trayID}
	id.size = uint32(unsafe.Sizeof(id))
	var rect struct{ left, top, right, bottom int32 }
	hr, _, _ := shellIconRect.Call(uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&rect)))
	p := point{rect.left, rect.top}
	if int32(hr) < 0 {
		user32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&p)))
	}
	return p
}

func popup(hwnd uintptr, labels Menu) Action {
	menu, _, _ := user32.NewProc("CreatePopupMenu").Call()
	if menu == 0 {
		return Show
	}
	defer user32.NewProc("DestroyMenu").Call(menu)

	appendItem := user32.NewProc("AppendMenuW")
	for _, item := range []struct {
		id    Action
		label string
	}{{Show, labels.Show}, {Check, labels.Check}, {Pause, labels.Pause}, {Whitelist, labels.Whitelist}, {BlockLog, labels.Log}, {Settings, labels.Settings}, {Quit, labels.Quit}} {
		if item.id == Quit {
			appendItem.Call(menu, 0x800, 0, 0) // MF_SEPARATOR
		}
		flags := uintptr(0)
		if !labels.enabled(item.id) {
			flags = 1 // MF_GRAYED
		}
		text, err := windows.UTF16PtrFromString(item.label)
		if err != nil || item.label == "" {
			return Show
		}
		ok, _, _ := appendItem.Call(menu, flags, uintptr(item.id), uintptr(unsafe.Pointer(text)))
		if ok == 0 {
			return Show
		}
	}
	user32.NewProc("SetMenuDefaultItem").Call(menu, uintptr(Show), 0)
	p := iconPosition(hwnd)
	user32.NewProc("SetForegroundWindow").Call(hwnd)
	// TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN
	command, _, _ := user32.NewProc("TrackPopupMenuEx").Call(menu, 0x1a2, uintptr(p.x), uintptr(p.y), hwnd, 0)
	postMessage.Call(hwnd, 0, 0, 0) // WM_NULL lets a second tray menu dismiss normally.
	return Action(command)
}
