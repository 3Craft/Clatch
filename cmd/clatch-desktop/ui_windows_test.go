//go:build windows && (amd64 || arm64)

package main

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Exercise the real GetWindowTextW ABI. Swapped buffer and length arguments
// silently turn an edited allowlist into an empty policy without a Go error.
func TestReadEntriesFromNativeDialog(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	template := dialogTemplate(controls())
	instance, _, _ := uiKernel.NewProc("GetModuleHandleW").Call(0)
	create := uiUser.NewProc("CreateDialogIndirectParamW")
	noHandler := windows.NewCallback(func(hwnd, message, wParam, lParam uintptr) uintptr { return 0 })
	hwnd, _, err := create.Call(instance, uintptr(unsafe.Pointer(&template[0])), 0, noHandler, 0)
	runtime.KeepAlive(template)
	if hwnd == 0 {
		t.Fatal(err)
	}
	defer uiUser.NewProc("DestroyWindow").Call(hwnd)
	entries := "192.0.2.1\r\n198.51.100.0/24"
	setItem(hwnd, idEntries, entries)
	if got := editText(hwnd); got != entries {
		t.Fatalf("dialog entries: got %q, want %q", got, entries)
	}
}

func TestPauseMinutes(t *testing.T) {
	got, err := pauseDuration(" 30 ")
	if err != nil || got.Minutes() != 30 {
		t.Fatalf("30 minutes: %v %v", got, err)
	}
	for _, raw := range []string{"", "-3", "0", "0.5", "9999999999999", "1m"} {
		if _, err := pauseDuration(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}
