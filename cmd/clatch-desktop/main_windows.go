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
)

const (
	wmSize       = 0x5
	wmClose      = 0x10
	wmMinMax     = 0x24
	wmInitDialog = 0x110
	wmCommand    = 0x111
	wmWorkDone   = 0x8001
	enChange     = 0x300
	dlgWidth     = 402
	dlgHeight    = 322
)

type uiRect32 struct{ left, top, right, bottom int32 }
type uiPoint struct{ x, y int32 }
type uiMinMaxInfo struct{ reserved, maxSize, maxPosition, minTrack, maxTrack uiPoint }

type desktopControl struct {
	id, class                      int
	text                           string
	style                          uint32
	x, y, w, h                     int
	expandX, expandY, moveX, moveY bool
}

func controls() []desktopControl {
	const (
		label   = 0x82
		edit    = 0x81
		button  = 0x80
		tab     = 0x10000
		group   = 0x20000
		border  = 0x800000
		vscroll = 0x200000
		// Edit styles: multiline, auto-vscroll, accept Return, read only.
		multiline = 0x4 | 0x40
	)
	return []desktopControl{
		{idTitle, label, tr("Host protection", "主机网络保护"), 0, 12, 11, 96, 12, false, false, false, false},
		{idStatus, label, tr("Checking…", "正在检查…"), 0, 110, 11, 182, 13, true, false, false, false},
		{idRefresh, button, tr("&Refresh status", "刷新状态(&R)"), tab | group, 298, 6, 92, 18, false, false, true, false},
		{idSource, label, "", 0x4000 | 0x80, 12, 29, 378, 11, true, false, false, false}, // SS_PATHELLIPSIS | SS_NOPREFIX
		{idAllow, label, tr("Direct IPv4 exceptions", "允许直连的 IPv4 地址"), 0, 12, 48, 378, 12, true, false, false, false},
		{idHelp, label, tr("Enter one proxy server IP or CIDR per line. Loopback is included automatically.", "每行填写一个代理节点 IP 或 CIDR 网段。本机回环地址会自动放行。"), 0, 12, 64, 378, 18, true, false, false, false},
		{idEntries, edit, "", tab | group | border | vscroll | multiline | 0x1000, 12, 83, 378, 57, true, true, false, false},
		{idRoute, label, tr("Before you enable protection", "启用前请确认"), 0, 12, 150, 378, 12, true, false, false, true},
		{idRouteHelp, label, tr("Use a local HTTP/SOCKS proxy. TUN / Fake-IP, direct DNS and LAN access may stop working. Closing this app leaves the rules in place.", "请使用本地 HTTP/SOCKS 代理。TUN / Fake-IP、直连 DNS 和内网访问可能中断。关闭窗口后，已启用的规则仍然有效。"), 0, 12, 166, 378, 28, true, false, false, true},
		{idResult, edit, "", tab | group | border | vscroll | multiline | 0x800, 12, 198, 378, 67, true, false, false, true},
		{idAdmin, button, tr("Administrator…", "管理员模式…"), tab | group, 12, 293, 84, 19, false, false, false, true},
		{idPreview, button, tr("&Preview", "预览规则(&P)"), tab, 120, 293, 82, 19, false, false, true, true},
		{idApply, button, tr("&Enable…", "启用保护…(&E)"), tab, 208, 293, 84, 19, false, false, true, true},
		{idRemove, button, tr("Re&move…", "解除保护…(&M)"), tab, 298, 293, 92, 19, false, false, true, true},
	}
}

// DLGTEMPLATE and DLGITEMTEMPLATE are packed and contain variable length UTF-16
// fields. Encode their wire layout explicitly, aligning each item to a DWORD.
func dialogTemplate(items []desktopControl) []byte {
	var b []byte
	word := func(n int) { b = binary.LittleEndian.AppendUint16(b, uint16(n)) }
	dword := func(n uint32) { b = binary.LittleEndian.AppendUint32(b, n) }
	str := func(s string) {
		for _, c := range utf16.Encode([]rune(s)) {
			word(int(c))
		}
		word(0)
	}
	dword(0x80cf0040 | 0x800) // WS_POPUPWINDOW, caption, sizing/system boxes, DS_SETFONT, DS_CENTER
	dword(0x40000)            // WS_EX_APPWINDOW
	word(len(items))
	word(0)
	word(0)
	word(dlgWidth)
	word(dlgHeight)
	word(0)
	word(0)
	str(tr("Clatch · Windows host guard", "Clatch · Windows 网络保护"))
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
	h := controlHandle(hwnd, idEntries)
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
		if c.moveX {
			r.left += dx
		}
		if c.moveY {
			r.top += dy
		}
		if c.expandX {
			r.right += dx
		}
		if c.expandY {
			r.bottom += dy
		}
		uiMove.Call(controlHandle(d.hwnd, c.id), uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom), 1)
	}
}

func (d *desktop) dialogProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmInitDialog:
		d.hwnd = hwnd
		var rect uiRect32
		uiWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rect)))
		d.minSize = uiPoint{rect.right - rect.left, rect.bottom - rect.top}
		uiSend.Call(controlHandle(hwnd, idEntries), 0xc5, 256*1024, 0) // EM_SETLIMITTEXT
		d.initialize()
		return 1
	case wmSize:
		if d.hwnd != 0 && wParam != 1 {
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
		if wParam>>16 == 0 && !d.busy {
			if id == 2 {
				uiEnd.Call(hwnd, 0)
			} else {
				d.click(id)
			}
			return 1
		}
	case wmWorkDone:
		select {
		case result := <-d.results:
			d.finish(result)
		default:
		}
		return 1
	case wmClose:
		if !d.busy {
			uiEnd.Call(hwnd, 0)
		}
		return 1
	}
	return 0
}

func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	uiUser.NewProc("SetProcessDPIAware").Call()
	lang, _, _ := uiKernel.NewProc("GetUserDefaultUILanguage").Call()
	chinese = lang&0x3ff == 4
	d := &desktop{items: controls(), results: make(chan uiResult, 1)}
	template := dialogTemplate(d.items)
	instance, _, _ := uiKernel.NewProc("GetModuleHandleW").Call(0)
	ret, _, err := uiDialog.Call(instance, uintptr(unsafe.Pointer(&template[0])), 0, windows.NewCallback(d.dialogProc), 0)
	runtime.KeepAlive(template)
	if int32(ret) == -1 {
		dialogMessage(0, tr("Window error", "窗口错误"), err.Error(), 0x10)
	}
}
