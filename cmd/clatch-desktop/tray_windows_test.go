//go:build windows && (amd64 || arm64)

package main

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestTrayCallbacks(t *testing.T) {
	const id = trayID << 16
	for _, tc := range []struct {
		name string
		v4   bool
		w, l uintptr
		want int
	}{
		{"mouse select", true, 0xfffe0012, id | 0x400, trayShow},
		{"keyboard select", true, 0, id | 0x401, trayShow},
		{"context menu", true, 0, id | 0x7b, trayMenu},
		{"another icon", true, 0, 0x400, 0},
		{"tooltip opened", true, 0, id | 0x406, 0},
		{"legacy click", false, trayID, 0x202, trayShow},
		{"legacy right click", false, trayID, 0x205, trayMenu},
		{"another legacy icon", false, trayID + 1, 0x202, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tray := trayIcon{hwnd: 1, v4: tc.v4}
			if got := tray.event(tc.w, tc.l); got != tc.want {
				t.Fatalf("tray event = %d, want %d", got, tc.want)
			}
			tray.hwnd = 0
			if got := tray.event(tc.w, tc.l); got != 0 {
				t.Fatalf("unregistered icon handled event: %d", got)
			}
		})
	}
}

// Use the real callback decoder, with a controllable registration outcome
// so the test can simulate Explorer restarting on a Windows CI worker.
type testTray struct {
	trayIcon
	available bool
}

func (t *testTray) add(hwnd, icon uintptr) bool { return t.available }
func (t *testTray) remove()                     {}

// A test-owned dialog exercises the same Windows messages as the caption
// buttons. Skip startup so this test does not read user settings or write WFP.
func TestTrayHideAndRestore(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	d := &desktop{items: controls()}
	proc := windows.NewCallback(func(hwnd, msg, w, l uintptr) uintptr {
		if msg == wmInitDialog {
			d.hwnd = hwnd
			d.ready = true
			return 1
		}
		return d.dialogProc(hwnd, msg, w, l)
	})
	template := dialogTemplate(d.items)
	instance, _, _ := uiKernel.NewProc("GetModuleHandleW").Call(0)
	hwnd, _, err := uiUser.NewProc("CreateDialogIndirectParamW").Call(instance, uintptr(unsafe.Pointer(&template[0])), 0, proc, 0)
	runtime.KeepAlive(template)
	if hwnd == 0 {
		t.Fatal(err)
	}
	defer uiUser.NewProc("DestroyWindow").Call(hwnd)
	// Represent a registered icon without requiring Explorer on Windows CI.
	tray := &testTray{trayIcon: trayIcon{hwnd: hwnd, v4: true}, available: true}
	d.tray = tray
	draft := "192.0.2.10\r\n198.51.100.0/24"
	setItem(hwnd, idEntries, draft)
	uiUser.NewProc("ShowWindow").Call(hwnd, 4) // SW_SHOWNOACTIVATE
	for _, tc := range []struct {
		name   string
		msg, w uintptr
	}{
		{"close", wmClose, 0},
		{"minimize", 0x112, 0xf020}, // WM_SYSCOMMAND / SC_MINIMIZE
		{"escape", wmCommand, 2},    // IDCANCEL
	} {
		uiSend.Call(hwnd, tc.msg, tc.w, 0)
		if visible, _, _ := uiUser.NewProc("IsWindowVisible").Call(hwnd); visible != 0 {
			t.Errorf("%s left window visible", tc.name)
		}
		uiSend.Call(hwnd, wmTray, 0, trayID<<16|0x400) // NIN_SELECT
		if visible, _, _ := uiUser.NewProc("IsWindowVisible").Call(hwnd); visible == 0 {
			t.Errorf("%s: tray click failed to restore window", tc.name)
		}
		if iconic, _, _ := uiUser.NewProc("IsIconic").Call(hwnd); iconic != 0 {
			t.Errorf("%s: restored window is minimized", tc.name)
		}
		if got := editText(hwnd); got != draft {
			t.Errorf("%s: restored draft = %q, want %q", tc.name, got, draft)
		}
	}
	// If Explorer forgets the icon and re-registration fails, the draft
	// must be reachable from the main window again.
	uiSend.Call(hwnd, wmClose, 0, 0)
	tray.available = false
	d.taskbarCreated = 0xc001 // test-local stand-in for the registered message
	uiSend.Call(hwnd, d.taskbarCreated, 0, 0)
	if visible, _, _ := uiUser.NewProc("IsWindowVisible").Call(hwnd); visible == 0 || d.hiddenToTray {
		t.Error("lost notification icon left the window hidden")
	}
}
