package shell

import (
	"testing"
	"time"

	desktop "clatch-gateway/apps/desktop/internal/ui"
	"clatch-gateway/internal/client"
	"github.com/egoist/mygo"
)

func TestDockActivationPolicy(t *testing.T) {
	defer mygo.App.SetActivationPolicy(mygo.App.ActivationPolicy())
	setDockPolicy(true)
	if mygo.App.ActivationPolicy() != mygo.ActivationPolicyAccessory {
		t.Fatal("hiding the Dock icon must still allow windows")
	}
	setDockPolicy(false)
	if mygo.App.ActivationPolicy() != mygo.ActivationPolicyRegular {
		t.Fatal("Dock icon was not restored")
	}
}

func TestShouldHideDock(t *testing.T) {
	cases := []struct {
		name                          string
		hidePref, hasVisible, canHide bool
		wantHide                      bool
	}{
		{"visible window keeps dock icon", false, true, true, false},
		{"closing all windows hides dock icon when menu bar is shown", false, false, true, true},
		{"no tray keeps dock icon even without visible window", false, false, false, false},
		{"hide preference hides dock icon with visible window", true, true, true, true},
		{"hide preference hides dock icon without tray", true, true, false, true},
		{"hide preference hides dock icon when hidden without tray", true, false, false, true},
	}
	for _, tc := range cases {
		if got := shouldHideDock(tc.hidePref, tc.hasVisible, tc.canHide); got != tc.wantHide {
			t.Fatalf("%s: shouldHideDock(%t, %t, %t) = %t, want %t", tc.name, tc.hidePref, tc.hasVisible, tc.canHide, got, tc.wantHide)
		}
	}
}

func TestExpiryCheckOnlyForOutstandingTimedPause(t *testing.T) {
	end := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	s := client.State{Mac: true, Status: client.Status{State: "paused", CanResume: true}}
	if !expiryCheckAt(s).IsZero() {
		t.Fatal("indefinite pause should not trigger a read")
	}
	s.Status.ExpiresAt = end.Format(time.RFC3339)
	check := expiryCheckAt(s)
	if !check.After(end) {
		t.Fatal("missing post-expiry read")
	}
	s.Busy = client.DisableWatch
	if !expiryCheckAt(s).IsZero() {
		t.Fatal("timer competes with authorization")
	}
	s.Busy, s.Updated = client.Idle, check
	if !expiryCheckAt(s).IsZero() {
		t.Fatal("stale report caused repeated reads")
	}
}

func TestWhitelistFocusAfterAuthorization(t *testing.T) {
	for _, op := range []client.Action{client.List, client.Add, client.Delete, client.UpdateGeoIP, client.ApplyGeoIP, client.Refresh, client.Pause, client.Resume} {
		var a application
		want := op == client.Add || op == client.Delete || op == client.ApplyGeoIP
		if a.finishListAuthorization(op) || a.finishListAuthorization(client.Idle) != want || a.finishListAuthorization(client.Idle) {
			t.Fatalf("unexpected focus transition for %d", op)
		}
		a.finishListAuthorization(op)
		a.cancelListFocus()
		if a.finishListAuthorization(client.Idle) {
			t.Fatalf("reopened dismissed list after %d", op)
		}
	}
}

func TestNativeControlsRemainAvailable(t *testing.T) {
	for _, state := range []client.State{{Mac: true}, {Linux: true}, {}} {
		opts := mainOptions(state, desktop.DefaultOptions(), func() {})
		if opts.Frameless || opts.HideWindowButtons || opts.DisableMinimize || opts.DisableMaximize || opts.DisableResize || opts.TitleBarStyle != mygo.TitleBarHidden || opts.TitleBarHeight == 0 || (opts.TrafficLightPosition != nil) != state.Mac {
			t.Fatalf("lost native title bar: %+v", opts)
		}
	}
}
