package wintray

import (
	"slices"
	"testing"
)

func TestTrayCallbacks(t *testing.T) {
	const id = trayID << 16
	for _, tc := range []struct {
		name string
		v4   bool
		w, l uintptr
		want Action
	}{
		{"mouse click", true, 0xfffe0012, id | 0x202, Show},
		{"mouse select", true, 0xfffe0012, id | 0x400, Show},
		{"keyboard select", true, 0, id | 0x401, Show},
		{"context menu", true, 0, id | 0x7b, openMenu},
		{"another icon", true, 0, 0x400, 0},
		{"tooltip opened", true, 0, id | 0x406, 0},
		{"legacy click", false, trayID, 0x202, Show},
		{"legacy right click", false, trayID, 0x205, openMenu},
		{"another legacy icon", false, trayID + 1, 0x202, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := registration{registered: true, v4: tc.v4}
			if got := r.event(tc.w, tc.l); got != tc.want {
				t.Fatalf("tray event = %d, want %d", got, tc.want)
			}
			r.registered = false
			if got := r.event(tc.w, tc.l); got != 0 {
				t.Fatalf("unregistered icon handled event: %d", got)
			}
		})
	}
}

func TestRegistrationRechecksAndRecovers(t *testing.T) {
	var calls []uintptr
	results := map[uintptr]bool{nimAdd: true, nimModify: true, nimSetVersion: true}
	r := registration{notify: func(op uintptr) bool {
		calls = append(calls, op)
		return results[op]
	}}
	check := func(wantRegistered, wantV4 bool, wantCalls ...uintptr) {
		t.Helper()
		calls = nil
		if got := r.ensure(); got != wantRegistered || r.v4 != wantV4 || !slices.Equal(calls, wantCalls) {
			t.Fatalf("registered=%t, v4=%t, calls=%v; want %t, %t, %v", got, r.v4, calls, wantRegistered, wantV4, wantCalls)
		}
	}
	check(true, true, nimAdd, nimSetVersion)
	check(true, true, nimModify)
	results[nimModify] = false // Explorer lost the icon.
	check(true, true, nimModify, nimAdd, nimSetVersion)
	results[nimAdd] = false // Explorer is not yet ready after restart.
	check(false, false, nimModify, nimAdd)
	results[nimAdd], results[nimSetVersion] = true, false
	check(true, false, nimAdd, nimSetVersion)
}

func TestMenuRevalidatesSelections(t *testing.T) {
	ready, busy, paused := Menu{}, Menu{Busy: true}, Menu{Paused: true}
	for _, tc := range []struct {
		shown, current Menu
		action         Action
		want           bool
	}{
		{ready, ready, Whitelist, true},
		{ready, ready, Pause, true},
		{ready, Menu{PauseDisabled: true}, Pause, false},
		{ready, Menu{PauseDisabled: true}, Whitelist, true},
		{paused, paused, Pause, true},
		{paused, paused, Quit, true},
		{busy, busy, Show, true},
		{ready, busy, Quit, false},
		{busy, ready, Pause, false},
		{ready, paused, Whitelist, true},
		{ready, paused, BlockLog, true},
		{ready, busy, BlockLog, false},
		{paused, ready, Pause, false},
		{ready, paused, Pause, false},
		{ready, ready, Lost, false},
		{ready, ready, 0, false},
	} {
		if got := tc.current.accepts(tc.action, tc.shown); got != tc.want {
			t.Errorf("selection %+v: got %t", tc, got)
		}
	}
}
