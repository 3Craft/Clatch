//go:build windows && (amd64 || arm64)

package main

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The preview follows the input column while the result pane grows independently.
// Check the actual mapped Win32 rectangles, including odd-pixel resize deltas.
func TestDesktopLayoutAtDefaultAndExpandedSizes(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	items := controls()
	template := dialogTemplate(items)
	instance, _, _ := uiKernel.NewProc("GetModuleHandleW").Call(0)
	noHandler := windows.NewCallback(func(hwnd, message, wParam, lParam uintptr) uintptr { return 0 })
	hwnd, _, err := uiUser.NewProc("CreateDialogIndirectParamW").Call(instance, uintptr(unsafe.Pointer(&template[0])), 0, noHandler, 0)
	runtime.KeepAlive(template)
	if hwnd == 0 {
		t.Fatal(err)
	}
	defer uiUser.NewProc("DestroyWindow").Call(hwnd)

	var original uiRect32
	uiWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&original)))
	d := desktop{hwnd: hwnd, items: items}
	for _, delta := range []int32{0, 247} {
		uiMove.Call(hwnd, 0, 0, uintptr(original.right-original.left+delta), uintptr(original.bottom-original.top+delta), 0)
		d.layout()
		var client uiRect32
		uiRect.Call(hwnd, uintptr(unsafe.Pointer(&client)))
		rects := make(map[int]uiRect32)
		for _, c := range items {
			var r uiRect32
			uiWindowRect.Call(controlHandle(hwnd, c.id), uintptr(unsafe.Pointer(&r)))
			uiUser.NewProc("MapWindowPoints").Call(0, hwnd, uintptr(unsafe.Pointer(&r)), 2)
			if r.left < 0 || r.top < 0 || r.right > client.right || r.bottom > client.bottom || r.left >= r.right || r.top >= r.bottom {
				t.Errorf("delta %d: control %d outside client (%+v in %+v)", delta, c.id, r, client)
			}
			for id, other := range rects {
				if r.left < other.right && r.right > other.left && r.top < other.bottom && r.bottom > other.top {
					t.Errorf("delta %d: controls %d and %d overlap", delta, c.id, id)
				}
			}
			rects[c.id] = r
		}
	}
}
