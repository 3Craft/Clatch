//go:build windows && (amd64 || arm64)

package main

import (
	"encoding/binary"
	"runtime"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Win32 dialogs provide system font metrics, localization-friendly dialog units,
// accessible standard controls, keyboard navigation and the UI message loop.
var (
	uiUser       = windows.NewLazySystemDLL("user32.dll")
	uiKernel     = windows.NewLazySystemDLL("kernel32.dll")
	uiDialog     = uiUser.NewProc("DialogBoxIndirectParamW")
	uiEnd        = uiUser.NewProc("EndDialog")
	uiItem       = uiUser.NewProc("GetDlgItem")
	uiSetText    = uiUser.NewProc("SetDlgItemTextW")
	uiLength     = uiUser.NewProc("GetWindowTextLengthW")
	uiRead       = uiUser.NewProc("GetWindowTextW")
	uiEnable     = uiUser.NewProc("EnableWindow")
	uiSend       = uiUser.NewProc("SendMessageW")
	uiPost       = uiUser.NewProc("PostMessageW")
	uiMap        = uiUser.NewProc("MapDialogRect")
	uiRect       = uiUser.NewProc("GetClientRect")
	uiWindowRect = uiUser.NewProc("GetWindowRect")
	uiMove       = uiUser.NewProc("MoveWindow")
)

const (
	idTitle = 101 + iota
	idStatus
	idRefresh
	idSource
	idAllow
	idHelp
	idEntries
	idRoute
	idRouteHelp
	idResult
	idPreview
	idApply
	idRemove
	idAdmin
	idBrand
	idResultLabel
	idLanguage
	idMinutesLabel
	idMinutes
	idPause
	idQuery
	idFind
	idAddEntry
	idDeleteEntry
)

const (
	wmSize       = 0x5
	wmClose      = 0x10
	wmMinMax     = 0x24
	wmInitDialog = 0x110
	wmCommand    = 0x111
	wmWorkDone   = 0x8001
	enChange     = 0x300
	dlgWidth     = 418
	dlgHeight    = 305
	headerHeight = 50
)

type uiRect32 struct{ left, top, right, bottom int32 }
type uiPoint struct{ x, y int32 }
type uiMinMaxInfo struct{ reserved, maxSize, maxPosition, minTrack, maxTrack uiPoint }

// Horizontal anchors share extra width between the two working columns.
type xAnchor int

const (
	anchorLeft xAnchor = iota
	anchorRight
	stretch
	leftColumn
	rightColumn
	columnDivider
)

type yAnchor int

const (
	anchorTop yAnchor = iota
	anchorBottom
	growDown
)

type desktopControl struct {
	id, class  int
	text       string
	style      uint32
	x, y, w, h int
	xAnchor    xAnchor
	yAnchor    yAnchor
}

func controls() []desktopControl {
	const (
		label       = 0x82
		edit        = 0x81
		button      = 0x80
		tab         = 0x10000
		group       = 0x20000
		buttonStyle = tab | 0x0b                   // BS_OWNERDRAW
		multiline   = tab | 0x200000 | 0x04 | 0x40 // ES_MULTILINE | ES_AUTOVSCROLL
	)
	return []desktopControl{
		{idBrand, label, "CLATCH", 0, 46, 8, 165, 11, anchorLeft, anchorTop},
		{idTitle, label, tr("Network protection", "网络保护"), 0, 46, 20, 165, 23, anchorLeft, anchorTop},
		{idStatus, label, tr("Checking…", "检查中…"), 0x201, 218, 16, 103, 20, anchorRight, anchorTop}, // SS_CENTER | SS_CENTERIMAGE
		{idRefresh, button, tr("&Refresh status", "刷新状态(&R)"), buttonStyle | group, 328, 16, 75, 20, anchorRight, anchorTop},
		{idAllow, label, tr("Direct connections", "直连白名单"), 0, 19, 62, 180, 15, leftColumn, anchorTop},
		{idHelp, label, tr("One IPv4 address or CIDR per line. Loopback is always allowed.", "每行一个 IPv4 地址或 CIDR 网段，自动放行本机回环。"), 0, 19, 80, 180, 23, leftColumn, anchorTop},
		{idEntries, edit, "", multiline | group | 0x1000, 19, 106, 180, 38, leftColumn, growDown},
		{idPreview, button, tr("&Preview rules", "预览规则(&P)"), buttonStyle, 116, 148, 83, 18, columnDivider, anchorBottom},
		{idResultLabel, label, tr("Rule details", "规则详情"), 0, 222, 62, 177, 15, rightColumn, anchorTop},
		{idResult, edit, "", multiline | 0x800, 222, 81, 177, 85, rightColumn, growDown}, // ES_READONLY
		{idRoute, label, tr("Before enabling", "启用前"), 0, 22, 178, 82, 16, anchorLeft, anchorBottom},
		{idRouteHelp, label, tr("Use a local HTTP/SOCKS proxy. Protection may interrupt TUN, Fake-IP, direct DNS and LAN access. Rules stay active after closing.", "请使用本地 HTTP/SOCKS 代理。TUN、Fake-IP、直连 DNS 和内网访问可能中断。关闭窗口后保护仍然生效。"), 0, 108, 177, 288, 29, stretch, anchorBottom},
		{idSource, label, "", 0x4000 | 0x80, 16, 209, 386, 12, stretch, anchorBottom}, // SS_PATHELLIPSIS | SS_NOPREFIX
		{idQuery, edit, "", tab | 0x800000 | 0x80, 16, 226, 132, 18, anchorLeft, anchorBottom},
		{idFind, button, tr("Find next", "查找下一项"), buttonStyle, 153, 226, 64, 18, anchorLeft, anchorBottom},
		{idAddEntry, button, tr("Add entry", "添加条目"), buttonStyle, 222, 226, 78, 18, anchorLeft, anchorBottom},
		{idDeleteEntry, button, tr("Delete entry", "删除条目"), buttonStyle, 305, 226, 98, 18, anchorLeft, anchorBottom},
		{idLanguage, button, "Language / 语言", buttonStyle, 16, 252, 98, 20, anchorLeft, anchorBottom},
		{idMinutesLabel, label, tr("Pause (minutes)", "暂停时长（分钟）"), 0, 121, 255, 83, 14, anchorLeft, anchorBottom},
		{idMinutes, edit, "", tab | 0x800000 | 0x2000, 210, 252, 43, 19, anchorLeft, anchorBottom},
		{idPause, button, tr("Pause protection", "暂停防护"), buttonStyle, 260, 252, 143, 20, anchorLeft, anchorBottom},
		{idAdmin, button, tr("Administrator…", "管理员模式…"), buttonStyle | group, 15, 279, 86, 20, anchorLeft, anchorBottom},
		{idRemove, button, tr("Re&move protection…", "解除保护(&M)…"), buttonStyle, 198, 279, 96, 20, anchorRight, anchorBottom},
		{idApply, button, tr("&Enable protection…", "启用保护(&E)…"), buttonStyle, 301, 279, 102, 20, anchorRight, anchorBottom},
	}
}

// DLGTEMPLATE and DLGITEMTEMPLATE are packed and contain variable length UTF-16
// fields. Encode their wire layout explicitly, aligning each item to a DWORD.
func dialogTemplate(items []desktopControl) []byte {
	return encodeDialog(tr("Clatch · Windows host guard", "Clatch · Windows 网络保护"), dlgWidth, dlgHeight, 0x80cf0840, 0x40000, items)
}

func encodeDialog(caption string, width, height int, style, extendedStyle uint32, items []desktopControl) []byte {
	var b []byte
	word := func(n int) { b = binary.LittleEndian.AppendUint16(b, uint16(n)) }
	dword := func(n uint32) { b = binary.LittleEndian.AppendUint32(b, n) }
	str := func(s string) {
		for _, c := range utf16.Encode([]rune(s)) {
			word(int(c))
		}
		word(0)
	}
	dword(style)
	dword(extendedStyle)
	word(len(items))
	word(0)
	word(0)
	word(width)
	word(height)
	word(0)
	word(0)
	str(caption)
	word(9)
	str("Segoe UI")
	for _, item := range items {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		dword(0x50000000 | item.style) // WS_CHILD | WS_VISIBLE
		dword(0)
		word(item.x)
		word(item.y)
		word(item.w)
		word(item.h)
		word(item.id)
		word(0xffff)
		word(item.class)
		str(item.text)
		word(0)
	}
	return b
}

func setItem(hwnd uintptr, id int, value string) {
	ptr, err := windows.UTF16PtrFromString(value)
	if err != nil {
		return
	}
	uiSetText.Call(hwnd, uintptr(id), uintptr(unsafe.Pointer(ptr)))
}

func controlHandle(hwnd uintptr, id int) uintptr {
	h, _, _ := uiItem.Call(hwnd, uintptr(id))
	return h
}

func editText(hwnd uintptr) string {
	return itemText(hwnd, idEntries)
}

func itemText(hwnd uintptr, id int) string {
	h := controlHandle(hwnd, id)
	n, _, _ := uiLength.Call(h)
	buf := make([]uint16, n+1)
	count, _, _ := uiRead.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf[:count])
}

func (d *desktop) layout() {
	var design, client uiRect32
	design.right, design.bottom = dlgWidth, dlgHeight
	uiMap.Call(d.hwnd, uintptr(unsafe.Pointer(&design)))
	uiRect.Call(d.hwnd, uintptr(unsafe.Pointer(&client)))
	dx, dy := client.right-design.right, client.bottom-design.bottom
	for _, c := range d.items {
		r := uiRect32{int32(c.x), int32(c.y), int32(c.w), int32(c.h)}
		uiMap.Call(d.hwnd, uintptr(unsafe.Pointer(&r)))
		switch c.xAnchor {
		case anchorRight:
			r.left += dx
		case stretch:
			r.right += dx
		case leftColumn:
			r.right += dx / 2
		case rightColumn:
			r.left += dx / 2
			r.right += dx - dx/2
		case columnDivider:
			r.left += dx / 2
		}
		switch c.yAnchor {
		case anchorBottom:
			r.top += dy
		case growDown:
			r.bottom += dy
		}
		uiMove.Call(controlHandle(d.hwnd, c.id), uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom), 1)
	}
}

func (d *desktop) dialogProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	if d.taskbarCreated != 0 && msg == d.taskbarCreated {
		if !d.tray.add(hwnd, d.icons[0]) && d.hiddenToTray {
			d.restoreFromTray()
		}
		return 1
	}
	if d.theme != nil {
		if result, handled := d.theme.handle(hwnd, msg, wParam, lParam); handled {
			return result
		}
	}
	switch msg {
	case wmInitDialog:
		d.hwnd = hwnd
		d.theme = newDesktopTheme(hwnd)
		d.icons = setWindowIcons(hwnd)
		d.initTray()
		var rect uiRect32
		uiWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rect)))
		d.minSize = uiPoint{rect.right - rect.left, rect.bottom - rect.top}
		uiSend.Call(controlHandle(hwnd, idEntries), 0xc5, 256*1024, 0) // EM_SETLIMITTEXT
		d.initialize()
		return 1
	case wmTray:
		d.trayCallback(wParam, lParam)
		return 1
	case 0x112: // WM_SYSCOMMAND
		if wParam&0xfff0 == 0xf020 && d.hideToTray() { // SC_MINIMIZE
			return 1
		}
	case wmSize:
		if wParam == 1 && !d.hiddenToTray { // SIZE_MINIMIZED, e.g. via ShowWindow
			d.hideToTray()
		} else if d.hwnd != 0 && wParam != 1 {
			d.layout()
		}
	case wmMinMax:
		if d.minSize.x != 0 {
			uiKernel.NewProc("RtlMoveMemory").Call(lParam+unsafe.Offsetof(uiMinMaxInfo{}.minTrack), uintptr(unsafe.Pointer(&d.minSize)), unsafe.Sizeof(d.minSize))
			return 1
		}
	case wmCommand:
		id := int(wParam & 0xffff)
		if id == idEntries && wParam>>16 == enChange && d.ready && !d.busy {
			d.edited = true
			d.setUnverified()
			return 1
		}
		if wParam>>16 == 0 {
			if id == 2 {
				uiSend.Call(hwnd, wmClose, 0, 0)
			} else if !d.busy {
				d.click(id)
			}
			return 1
		}
	case wmPauseEvent:
		select {
		case event := <-d.pauseEvents:
			d.onPauseEvent(event)
		default:
		}
		return 1
	case wmWorkDone:
		select {
		case result := <-d.results:
			d.finish(result)
		default:
		}
		return 1
	case wmClose:
		if !d.hideToTray() && !d.busy {
			uiEnd.Call(hwnd, 0)
		}
		return 1
	case 0x2: // WM_DESTROY, including exit and the handoff to an elevated window
		if d.tray != nil {
			d.tray.remove()
		}
	}
	return 0
}

func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	uiUser.NewProc("SetProcessDPIAware").Call()
	lang, _, _ := uiKernel.NewProc("GetUserDefaultUILanguage").Call()
	systemChinese = lang&0x3ff == 4
	useLanguage(readPreference("Language", "system"))
	d := &desktop{items: controls(), results: make(chan uiResult, 1)}
	template := dialogTemplate(d.items)
	instance, _, _ := uiKernel.NewProc("GetModuleHandleW").Call(0)
	ret, _, err := uiDialog.Call(instance, uintptr(unsafe.Pointer(&template[0])), 0, windows.NewCallback(d.dialogProc), 0)
	runtime.KeepAlive(template)
	if d.theme != nil {
		d.theme.close()
	}
	for _, icon := range d.icons {
		if icon != 0 {
			uiUser.NewProc("DestroyIcon").Call(icon)
		}
	}
	if int32(ret) == -1 {
		showPrompt(0, promptSpec{Title: tr("Clatch could not open", "Clatch 窗口打开失败"), Body: err.Error()})
	}
}
