package shell

import (
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"github.com/egoist/mygo"
)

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

func TestMenuAnchor(t *testing.T) {
	displays := []mygo.Display{
		{Bounds: mygo.Rectangle{Width: 1200, Height: 800}, WorkArea: mygo.Rectangle{Y: 28, Width: 1200, Height: 736}},
		{Bounds: mygo.Rectangle{X: -1200, Y: -300, Width: 1200, Height: 800}, WorkArea: mygo.Rectangle{X: -1200, Y: -272, Width: 1200, Height: 736}},
	}
	icon := mygo.Rectangle{X: 915, Width: 32, Height: 28}
	panel := mygo.Rectangle{Width: 378, Height: 408}
	// The shortcut activated a menu item with the cursor in the Dock.
	bad := mygo.Rectangle{X: 0, Y: 760, Width: 32, Height: 28}
	r, d, ok := menuAnchor(bad, icon, displays)
	if !ok || r != icon || panelPosition(r, d.WorkArea, panel) != (mygo.Point{X: 742, Y: 33}) {
		t.Fatal("keyboard activation lost the menu bar")
	}
	other := mygo.Rectangle{X: -34, Y: -300, Width: 32, Height: 28}
	r, d, ok = menuAnchor(other, icon, displays)
	if !ok || r != other || panelPosition(r, d.WorkArea, panel) != (mygo.Point{X: -378, Y: -267}) {
		t.Fatal("click on a secondary display must override the cached location")
	}
	if _, _, ok := menuAnchor(bad, other, displays[:1]); ok {
		t.Fatal("must not use a disconnected display")
	}
}
