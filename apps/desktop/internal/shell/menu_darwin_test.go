package shell

import (
	"testing"

	"github.com/egoist/mygo"
)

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
