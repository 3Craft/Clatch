//go:build windows && (amd64 || arm64)

package wintray

import (
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"clatch-gateway/apps/desktop/assets"
)

// The hidden window, icon resource, message pump and callback are real.
// Substitute the Shell_NotifyIcon calls so tests need neither Explorer nor
// access to an interactive user's notification area.
func TestOwnerThread(t *testing.T) {
	if size := unsafe.Sizeof(notificationIconData{}); size != 976 {
		t.Fatalf("NOTIFYICONDATAW layout: %d", size)
	}
	var offline, deleted atomic.Bool
	notify := func(hwnd, icon, command uintptr) bool {
		if hwnd == 0 || icon == 0 {
			t.Error("missing window or icon handle")
			return false
		}
		if command == nimDelete {
			deleted.Store(true)
		}
		return !offline.Load()
	}
	events := make(chan Action, 4)
	tray, err := newTray(assets.Mark, func(action Action) { events <- action }, notify)
	if err != nil {
		t.Fatal(err)
	}
	defer tray.Close()
	tray.SetMenu(Menu{Show: "Show", Whitelist: "Whitelist", Log: "Block log", Pause: "Pause", Quit: "Quit"})
	if !tray.Available() {
		t.Fatal("notification icon unavailable")
	}
	expect := func(msg, param uintptr, want Action) {
		t.Helper()
		ok, _, err := postMessage.Call(tray.hwnd, msg, 0, param)
		if ok == 0 {
			t.Fatal(err)
		}
		select {
		case action := <-events:
			if action != want {
				t.Fatalf("event: got %d, want %d", action, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("missing action %d", want)
		}
	}
	expect(wmTray, trayID<<16|0x401, Show)
	entry, ok := owners.Load(tray.hwnd)
	if !ok {
		t.Fatal("window not registered")
	}
	offline.Store(true)
	expect(entry.(*owner).taskbarCreated, 0, Lost)
	if tray.Available() {
		t.Fatal("reported a lost icon as registered")
	}
	offline.Store(false)
	if !tray.Available() {
		t.Fatal("registration did not recover after Explorer restart")
	}
	tray.Close()
	if !deleted.Load() || tray.Available() {
		t.Fatal("icon survived window shutdown")
	}
	if _, ok := owners.Load(tray.hwnd); ok {
		t.Fatal("owner reference leaked")
	}
}

func TestFailedRegistration(t *testing.T) {
	if tray, err := newTray(assets.Mark, func(Action) {}, func(uintptr, uintptr, uintptr) bool { return false }); err == nil || tray != nil {
		t.Fatal("New must surface a failed NIM_ADD")
	}
}
