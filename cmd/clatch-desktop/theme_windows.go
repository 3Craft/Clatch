//go:build windows && (amd64 || arm64)

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// The dialog keeps standard controls for keyboard navigation, accessibility,
// selection and editing. Only their presentation and surrounding surfaces change.
var (
	gdi          = windows.NewLazySystemDLL("gdi32.dll")
	createBrush  = gdi.NewProc("CreateSolidBrush")
	deleteObject = gdi.NewProc("DeleteObject")
	selectObject = gdi.NewProc("SelectObject")
	setTextColor = gdi.NewProc("SetTextColor")
	setBkColor   = gdi.NewProc("SetBkColor")
	setBkMode    = gdi.NewProc("SetBkMode")
	fillRect     = uiUser.NewProc("FillRect")
	frameRect    = uiUser.NewProc("FrameRect")
	drawText     = uiUser.NewProc("DrawTextW")
	drawFocus    = uiUser.NewProc("DrawFocusRect")
	mapPoints    = uiUser.NewProc("MapWindowPoints")
	controlID    = uiUser.NewProc("GetDlgCtrlID")
	sysColor     = uiUser.NewProc("GetSysColor")
	drawIcon     = uiUser.NewProc("DrawIconEx")
	getStock     = gdi.NewProc("GetStockObject")
	setDCBrush   = gdi.NewProc("SetDCBrushColor")
	roundRect    = gdi.NewProc("RoundRect")
	saveDC       = gdi.NewProc("SaveDC")
	restoreDC    = gdi.NewProc("RestoreDC")
	copyStruct   = uiKernel.NewProc("RtlMoveMemory")
)

// Tokens are written as conventional RGB hex and converted only at the GDI boundary.
type tone uint32

const (
	canvas        tone = 0xf3f6f5
	paper         tone = 0xffffff
	masthead      tone = 0x113e43
	headerButton  tone = 0x215057
	headerEdge    tone = 0x528186
	statusSurface tone = 0xd1e9e7
	statusInk     tone = 0x153d42
	accent        tone = 0x006b6e
	accentDown    tone = 0x005256
	ink           tone = 0x172e32
	subtle        tone = 0x465d60
	line          tone = 0xc8d7d5
	note          tone = 0xfbf1da
	noteInk       tone = 0x644619
	accentLight   tone = 0xacdeda
	field         tone = 0xf0f6f5
	disabledInk   tone = 0x586c6c
)

func (c tone) colorref() uintptr {
	return uintptr((c&0xff)<<16 | c&0xff00 | c>>16)
}

type desktopTheme struct {
	hwnd         uintptr
	dpi          int32
	highContrast bool
	brushes      map[uintptr]uintptr
	fonts        []uintptr
	buttonFont   uintptr
}

func newTheme(hwnd uintptr) *desktopTheme {
	var dpi uintptr
	if getDPI := uiUser.NewProc("GetDpiForWindow"); getDPI.Find() == nil {
		dpi, _, _ = getDPI.Call(hwnd)
	}
	if dpi == 0 {
		dpi = 96
	}
	t := &desktopTheme{hwnd: hwnd, dpi: int32(dpi), brushes: map[uintptr]uintptr{}}
	t.readContrast()
	return t
}

func newDesktopTheme(hwnd uintptr) *desktopTheme {
	t := newTheme(hwnd)
	family := tr("Segoe UI", "Microsoft YaHei UI")
	body := t.font(family, 9, 400)
	muted := t.font(family, 8, 400)
	section := t.font(family, 12, 600)
	t.buttonFont = t.font(family, 9, 600)
	for _, id := range []int{idHelp, idRouteHelp, idResult, idStatus} {
		t.setFont(id, body)
	}
	for _, id := range []int{idAllow, idResultLabel} {
		t.setFont(id, section)
	}
	t.setFont(idTitle, t.font(family, 17, 600))
	t.setFont(idBrand, t.font("Segoe UI", 8, 700))
	t.setFont(idSource, muted)
	t.setFont(idRoute, t.buttonFont)
	t.setFont(idEntries, t.font("Consolas", 10, 400))
	margin := uintptr(t.px(6))
	for _, id := range []int{idEntries, idResult} {
		// Both margins are specified in physical pixels (EM_SETMARGINS).
		uiSend.Call(controlHandle(hwnd, id), 0xd3, 3, margin|(margin<<16))
	}
	for _, id := range []int{idRefresh, idAdmin, idApply, idRemove, idPreview} {
		t.setFont(id, t.buttonFont)
	}
	return t
}

func (t *desktopTheme) font(family string, points int32, weight uintptr) uintptr {
	name, _ := windows.UTF16PtrFromString(family)
	height := -(points*t.dpi + 36) / 72
	font, _, _ := gdi.NewProc("CreateFontW").Call(uintptr(height), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(name)))
	if font != 0 {
		t.fonts = append(t.fonts, font)
	}
	return font
}

func (t *desktopTheme) setFont(id int, font uintptr) {
	if font != 0 {
		uiSend.Call(controlHandle(t.hwnd, id), 0x30, font, 0)
	} // WM_SETFONT
}

func (t *desktopTheme) readContrast() {
	var hc struct {
		size, flags uint32
		scheme      *uint16
	}
	hc.size = uint32(unsafe.Sizeof(hc))
	ok, _, _ := uiUser.NewProc("SystemParametersInfoW").Call(0x42, uintptr(hc.size), uintptr(unsafe.Pointer(&hc)), 0)
	t.highContrast = ok != 0 && hc.flags&1 != 0
}

// Use the user's current colors in Windows high-contrast themes.
func (t *desktopTheme) color(c tone) uintptr {
	if !t.highContrast {
		return c.colorref()
	}
	index := uintptr(5) // COLOR_WINDOW
	switch c {
	case ink, subtle, disabledInk, statusInk, noteInk, line, headerEdge:
		index = 8 // WINDOWTEXT
	case masthead, headerButton, accent, accentDown:
		index = 13 // HIGHLIGHT
	case accentLight:
		index = 14 // HIGHLIGHTTEXT
	}
	r, _, _ := sysColor.Call(index)
	return r
}

func (t *desktopTheme) brush(c tone) uintptr {
	color := t.color(c)
	if h := t.brushes[color]; h != 0 {
		return h
	}
	h, _, _ := createBrush.Call(color)
	t.brushes[color] = h
	return h
}

func (t *desktopTheme) close() {
	for _, brush := range t.brushes {
		deleteObject.Call(brush)
	}
	for _, font := range t.fonts {
		deleteObject.Call(font)
	}
}

func (t *desktopTheme) px(n int32) int32 { return (n*t.dpi + 48) / 96 }

func (t *desktopTheme) rect(id int) uiRect32 {
	var r uiRect32
	handle := controlHandle(t.hwnd, id)
	uiRect.Call(handle, uintptr(unsafe.Pointer(&r)))
	mapPoints.Call(handle, t.hwnd, uintptr(unsafe.Pointer(&r)), 2)
	return r
}

func inset(r uiRect32, x, y int32) uiRect32 {
	return uiRect32{r.left + x, r.top + y, r.right - x, r.bottom - y}
}

func (t *desktopTheme) surface(dc uintptr, r uiRect32, bg tone) {
	fillRect.Call(dc, uintptr(unsafe.Pointer(&r)), t.brush(bg))
}

func (t *desktopTheme) outline(dc uintptr, r uiRect32, edge tone) {
	frameRect.Call(dc, uintptr(unsafe.Pointer(&r)), t.brush(edge))
}

func (t *desktopTheme) background(dc uintptr) {
	var bounds uiRect32
	uiRect.Call(t.hwnd, uintptr(unsafe.Pointer(&bounds)))
	t.surface(dc, bounds, canvas)
	band := uiRect32{bottom: headerHeight}
	uiMap.Call(t.hwnd, uintptr(unsafe.Pointer(&band)))
	band.right = bounds.right
	t.surface(dc, band, masthead)
	brand := t.rect(idBrand)
	title := t.rect(idTitle)
	icon, _, _ := uiSend.Call(t.hwnd, 0x7f, 1, 0) // WM_GETICON / ICON_BIG
	side := min(title.bottom-brand.top, t.px(42))
	if icon != 0 {
		drawIcon.Call(dc, uintptr(brand.left-t.px(12)-side), uintptr((band.bottom-side)/2), icon, uintptr(side), uintptr(side), 0, 0, 3)
	}
	left, preview := t.rect(idAllow), t.rect(idPreview)
	right, result := t.rect(idResultLabel), t.rect(idResult)
	cardPad := t.px(10)
	cardLeft := inset(uiRect32{left.left, left.top, left.right, preview.bottom}, -cardPad, -cardPad)
	cardRight := inset(uiRect32{right.left, right.top, result.right, preview.bottom}, -cardPad, -cardPad)
	for _, card := range []uiRect32{cardLeft, cardRight} {
		t.surface(dc, card, paper)
		t.outline(dc, card, line)
	}
	entryFrame := inset(t.rect(idEntries), -t.px(2), -t.px(2))
	t.outline(dc, entryFrame, line)
	noteTitle, noteBody := t.rect(idRoute), t.rect(idRouteHelp)
	box := inset(uiRect32{noteTitle.left, min(noteTitle.top, noteBody.top), noteBody.right, max(noteTitle.bottom, noteBody.bottom)}, -cardPad, -t.px(3))
	t.surface(dc, box, note)
	stripe := box
	stripe.right = stripe.left + t.px(3)
	t.surface(dc, stripe, noteInk)
}

func (t *desktopTheme) controlColors(id int) (fg, bg tone) {
	switch id {
	case idBrand:
		return accentLight, masthead
	case idTitle:
		return accentLight, masthead // title uses pure white in the standard palette
	case idStatus:
		return statusInk, statusSurface
	case idSource:
		return subtle, canvas
	case idRoute, idRouteHelp:
		return noteInk, note
	case idAllow, idResultLabel:
		return ink, paper
	case idEntries, idPromptBody:
		return ink, paper
	case idResult:
		return ink, field
	default:
		return subtle, paper
	}
}

type drawItemInfo struct {
	kind, id, item, action, state uint32
	window, dc                    uintptr
	rect                          uiRect32
	data                          uintptr
}

func (t *desktopTheme) button(info drawItemInfo) {
	saved, _, _ := saveDC.Call(info.dc)
	defer restoreDC.Call(info.dc, saved)
	foreground, background, edge := ink, paper, line
	surround := canvas
	switch int(info.id) {
	case idRefresh:
		surround, foreground, background, edge = masthead, accentLight, headerButton, headerEdge
	case idApply:
		foreground, background, edge = accentLight, accent, accent
	case idPreview:
		surround, foreground, edge = paper, accent, line
		if t.highContrast {
			foreground = ink
		}
	case idAdmin:
		foreground, background, edge = subtle, canvas, canvas
	}
	switch {
	case info.state&4 != 0: // ODS_DISABLED
		foreground, background, edge = disabledInk, surround, surround
		if int(info.id) == idRefresh {
			foreground = accentLight
		}
	case info.state&1 != 0: // ODS_SELECTED
		foreground, background, edge = accentLight, accentDown, accentDown
	}
	t.surface(info.dc, info.rect, surround)
	// Layered round-rect fills use stock DC_BRUSH / NULL_PEN, avoiding a new
	// brush and pen per button paint.
	dcBrush, _, _ := getStock.Call(18)
	nullPen, _, _ := getStock.Call(8)
	selectObject.Call(info.dc, dcBrush)
	selectObject.Call(info.dc, nullPen)
	rounded := func(r uiRect32, c tone) {
		setDCBrush.Call(info.dc, t.color(c))
		radius := uintptr(t.px(8))
		roundRect.Call(info.dc, uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom), radius, radius)
	}
	rounded(info.rect, edge)
	rounded(inset(info.rect, t.px(1), t.px(1)), background)
	var caption [160]uint16
	n, _, _ := uiRead.Call(info.window, uintptr(unsafe.Pointer(&caption[0])), uintptr(len(caption)))
	selectObject.Call(info.dc, t.buttonFont)
	color := t.color(foreground)
	if !t.highContrast && foreground == accentLight {
		color = paper.colorref()
	}
	setTextColor.Call(info.dc, color)
	setBkMode.Call(info.dc, 1) // TRANSPARENT
	flags := uintptr(0x25)     // DT_SINGLELINE | DT_CENTER | DT_VCENTER
	if info.state&0x100 != 0 {
		flags |= 0x100000
	} // ODS_NOACCEL / DT_HIDEPREFIX
	drawText.Call(info.dc, uintptr(unsafe.Pointer(&caption[0])), n, uintptr(unsafe.Pointer(&info.rect)), flags)
	if info.state&0x10 != 0 && info.state&0x200 == 0 {
		r := inset(info.rect, t.px(4), t.px(4))
		drawFocus.Call(info.dc, uintptr(unsafe.Pointer(&r)))
	}
}

func (t *desktopTheme) handle(hwnd, msg, w, l uintptr) (uintptr, bool) {
	switch msg {
	case 0x14: // WM_ERASEBKGND
		t.background(w)
		return 1, true
	case 0x133, 0x138: // WM_CTLCOLOREDIT / WM_CTLCOLORSTATIC (includes read-only edit)
		id, _, _ := controlID.Call(l)
		fg, bg := t.controlColors(int(id))
		color := t.color(fg)
		if int(id) == idTitle && !t.highContrast {
			color = paper.colorref()
		}
		setTextColor.Call(w, color)
		setBkColor.Call(w, t.color(bg))
		return t.brush(bg), true
	case 0x2b: // WM_DRAWITEM
		if l != 0 {
			// Copy from the synchronous Win32 callback parameter into Go memory.
			// RtlMoveMemory keeps this boundary compatible with go vet/checkptr.
			var info drawItemInfo
			copyStruct.Call(uintptr(unsafe.Pointer(&info)), l, unsafe.Sizeof(info))
			if info.kind == 4 { // ODT_BUTTON
				t.button(info)
				return 1, true
			}
		}
	case 0x1a, 0x15: // WM_SETTINGCHANGE, WM_SYSCOLORCHANGE
		t.readContrast()
		uiUser.NewProc("RedrawWindow").Call(hwnd, 0, 0, 0x85) // invalidate, erase, all children
	}
	return 0, false
}
