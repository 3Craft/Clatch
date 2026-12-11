//go:build windows && (amd64 || arm64)

package main

import (
	_ "embed"
	"unsafe"
)

// PNG rendering of docs/assets/clatch-mark.svg. Windows accepts a PNG as the
// image payload of an icon resource and scales it to the system's icon metrics.
//
//go:embed clatch-mark.png
var windowMark []byte

func setWindowIcons(hwnd uintptr) (icons [2]uintptr) {
	getMetric := uiUser.NewProc("GetSystemMetrics")
	createIcon := uiUser.NewProc("CreateIconFromResourceEx")
	for size, metrics := range [][2]uintptr{{49, 50}, {11, 12}} { // small, large
		width, _, _ := getMetric.Call(metrics[0])
		height, _, _ := getMetric.Call(metrics[1])
		icon, _, _ := createIcon.Call(uintptr(unsafe.Pointer(&windowMark[0])), uintptr(len(windowMark)), 1, 0x00030000, width, height, 0)
		if icon != 0 {
			uiSend.Call(hwnd, 0x80, uintptr(size), icon) // WM_SETICON
			icons[size] = icon
		}
	}
	return icons
}
