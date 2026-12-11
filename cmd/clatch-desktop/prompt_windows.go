//go:build windows && (amd64 || arm64)

package main

import (
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	idPromptCancel  = 2 // IDCANCEL, including Escape
	idPromptAction  = idApply
	idPromptDetails = idResult
	idPromptBody    = 210
	promptWidth     = 300
	promptHeader    = 49
)

func promptTemplate(p promptSpec) []byte {
	const (
		label    = 0x82
		edit     = 0x81
		button   = 0x80
		tab      = 0x10000
		readOnly = tab | 0x04 | 0x40 | 0x800 // multiline, auto-scroll, read-only
		drawn    = tab | 0x0b                // owner-drawn button
		padding  = 15
		width    = promptWidth - 2*padding
	)
	var items []desktopControl
	add := func(id, class int, caption string, style uint32, x, y, w, h int) {
		items = append(items, desktopControl{id: id, class: class, text: caption, style: style, x: x, y: y, w: w, h: h})
	}
	add(idBrand, label, "CLATCH", 0, 43, 8, width-32, 12)
	add(idTitle, label, p.Title, 0x80, 43, 21, width-32, 24)
	y := promptHeader + 10
	// For an error, Windows may supply a long message. Let the user select
	// and scroll it just like the address list.
	bodyHeight := 32
	bodyStyle := uint32(readOnly)
	if p.Action == "" {
		bodyHeight = 52
		bodyStyle |= 0x200000 // WS_VSCROLL for system error text of unknown length
	}
	add(idPromptBody, edit, crlf(p.Body), bodyStyle, padding, y, width, bodyHeight)
	y += bodyHeight + 6
	if p.Details != "" {
		add(idResultLabel, label, tr("Allowed IPv4 addresses", "允许直连的 IPv4 地址"), 0, padding, y, width, 12)
		y += 15
		rows := min(4, strings.Count(strings.TrimSpace(p.Details), "\n")+1)
		style := uint32(readOnly)
		if rows == 4 {
			style |= 0x200000 // WS_VSCROLL
		}
		h := 8 + 12*rows
		add(idPromptDetails, edit, crlf(p.Details), style, padding, y, width, h)
		y += h + 7
	}
	if p.Note != "" {
		noteHeight := 35
		if strings.Contains(p.Note, "\n") {
			noteHeight += 18
		}
		add(idRouteHelp, edit, crlf(p.Note), readOnly, padding, y, width, noteHeight)
		y += noteHeight + 7
	}
	y += 9
	cancelText := tr("Cancel", "取消")
	cancelX := promptWidth - padding - 104 - 7 - 65
	if p.Action == "" {
		cancelText = tr("Close", "关闭")
		cancelX = promptWidth - padding - 65
	}
	add(idPromptCancel, button, cancelText, drawn, cancelX, y, 65, 20)
	if p.Action != "" {
		add(idPromptAction, button, p.Action, drawn, promptWidth-padding-104, y, 104, 20)
	}
	// WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_CENTER | DS_MODALFRAME | DS_SETFONT
	return encodeDialog("Clatch · "+p.Title, promptWidth, y+30, 0x80c808c0, 0, items)
}

// A callback allocated by windows.NewCallback lives for the process lifetime.
// Reuse one native thunk and release its per-window resources on destruction.
var (
	promptCallback = windows.NewCallback(promptProcedure)
	promptWindows  sync.Map // HWND -> *promptWindow
)

type promptWindow struct {
	*desktopTheme
	icons [2]uintptr
}

func showPrompt(owner uintptr, p promptSpec) bool {
	template := promptTemplate(p)
	instance, _, _ := uiKernel.NewProc("GetModuleHandleW").Call(0)
	result, _, _ := uiDialog.Call(instance, uintptr(unsafe.Pointer(&template[0])), owner, promptCallback, 0)
	runtime.KeepAlive(template)
	return p.Action != "" && result == idPromptAction
}

func initPrompt(hwnd uintptr) *promptWindow {
	t := newTheme(hwnd)
	pw := &promptWindow{desktopTheme: t, icons: setWindowIcons(hwnd)}
	family := tr("Segoe UI", "Microsoft YaHei UI")
	body := t.font(family, 9, 400)
	t.buttonFont = t.font(family, 9, 600)
	t.setFont(idBrand, t.font("Segoe UI", 8, 700))
	t.setFont(idTitle, t.font(family, 16, 600))
	t.setFont(idResultLabel, t.buttonFont)
	t.setFont(idPromptCancel, t.buttonFont)
	t.setFont(idPromptAction, t.buttonFont)
	t.setFont(idPromptBody, body)
	t.setFont(idRouteHelp, body)
	t.setFont(idPromptDetails, t.font("Consolas", 10, 400))
	for _, id := range []int{idRouteHelp, idPromptDetails} {
		margin := uintptr(t.px(7))
		uiSend.Call(controlHandle(hwnd, id), 0xd3, 3, margin|(margin<<16)) // EM_SETMARGINS
	}
	return pw
}

func (p *promptWindow) paint(dc uintptr) {
	var bounds uiRect32
	uiRect.Call(p.hwnd, uintptr(unsafe.Pointer(&bounds)))
	p.surface(dc, bounds, paper)
	band := uiRect32{bottom: promptHeader}
	uiMap.Call(p.hwnd, uintptr(unsafe.Pointer(&band)))
	band.right = bounds.right
	p.surface(dc, band, masthead)
	brand := p.rect(idBrand)
	size := p.px(35)
	if icon := p.icons[1]; icon != 0 {
		drawIcon.Call(dc, uintptr(brand.left-size-p.px(10)), uintptr((band.bottom-size)/2), icon, uintptr(size), uintptr(size), 0, 0, 3)
	}
	for _, id := range []int{idPromptDetails, idRouteHelp} {
		if controlHandle(p.hwnd, id) == 0 {
			continue
		}
		r := inset(p.rect(id), 0, -p.px(3))
		bg := field
		if id == idRouteHelp {
			bg = note
		}
		p.surface(dc, r, bg)
	}
	footer := bounds
	footer.top = p.rect(idPromptCancel).top - p.px(11)
	p.surface(dc, footer, canvas)
}

func promptProcedure(hwnd, msg, w, l uintptr) uintptr {
	if msg == wmInitDialog {
		promptWindows.Store(hwnd, initPrompt(hwnd))
		uiSend.Call(hwnd, 0x401, idPromptCancel, 0) // DM_SETDEFID
		uiUser.NewProc("SetFocus").Call(controlHandle(hwnd, idPromptCancel))
		return 0 // focus was set explicitly
	}
	value, ok := promptWindows.Load(hwnd)
	if !ok {
		return 0
	}
	pw := value.(*promptWindow)
	switch msg {
	case 0x14: // WM_ERASEBKGND
		pw.paint(w)
		return 1
	case wmCommand:
		if w>>16 != 0 {
			return 0
		}
		switch int(w & 0xffff) {
		case idPromptAction:
			if l != 0 && l == controlHandle(hwnd, idPromptAction) {
				uiEnd.Call(hwnd, idPromptAction)
				return 1
			}
		case idPromptCancel, 1: // IDCANCEL or a default IDOK command
			uiEnd.Call(hwnd, idPromptCancel)
			return 1
		}
	case wmClose:
		uiEnd.Call(hwnd, idPromptCancel)
		return 1
	case 0x82: // WM_NCDESTROY
		promptWindows.Delete(hwnd)
		pw.close()
		for _, icon := range pw.icons {
			if icon != 0 {
				uiUser.NewProc("DestroyIcon").Call(icon)
			}
		}
		return 0
	}
	if result, handled := pw.handle(hwnd, msg, w, l); handled {
		return result
	}
	return 0
}
