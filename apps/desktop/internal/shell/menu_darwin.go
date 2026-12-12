package shell

import (
	"log"
	"time"

	"clatch-gateway/apps/desktop/assets"
	"clatch-gateway/apps/desktop/internal/i18n"
	desktop "clatch-gateway/apps/desktop/internal/ui"
	"clatch-gateway/internal/client"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

type application struct {
	model             *desktop.Model
	main, list        *mygo.Window
	logWindow         *mygo.Window
	blocks            *desktop.BlockView
	tray              *mygo.Tray
	anchor            mygo.Rectangle
	quitting          bool
	listAuthorization bool
	expiryCheck       *time.Timer
}

func (a *application) ready() {
	a.model.OpenList = a.openList
	a.model.OpenLog = a.openLog
	tray, err := mygo.NewTray(mygo.TrayOptions{ID: "clatch", Icon: assets.Mark, ToolTip: "Clatch"})
	if err != nil {
		log.Print(err)
		mygo.App.SetActivationPolicy(mygo.ActivationPolicyRegular)
	} else {
		a.tray = tray
		// AppKit positions the status item asynchronously. Cache its
		// location after menu-bar layout, before a keyboard activation can
		// make Bounds report the pointer's location instead.
		sample := time.AfterFunc(500*time.Millisecond, func() {
			Dispatch(func() { a.anchor = tray.Bounds() })
		})
		mygo.App.OnWillQuit(func(*mygo.QuitEvent) { sample.Stop(); tray.Destroy() })
	}
	a.main = mygo.NewWindow(mygo.WindowOptions{
		Title: "Clatch", Width: 378, Height: 408, Hidden: a.tray != nil, Frameless: a.tray != nil,
		DisableResize: true, DisableMinimize: true, DisableMaximize: true, DisableFullScreen: true,
		AlwaysOnTop: a.tray != nil, SkipTaskbar: a.tray != nil, Content: ui.View(a.model.Panel),
	})
	a.interceptClose(a.main, a.hide)
	a.main.OnHide(a.stopExpiryCheck)
	mygo.App.OnWillQuit(func(*mygo.QuitEvent) { a.stopExpiryCheck() })
	a.main.OnFocus(a.cancelListFocus)
	if a.tray != nil {
		a.main.OnBlur(func() {
			st := a.model.Control.State()
			if st.Prompt == nil && st.Busy != client.EnableWatch && st.Busy != client.DisableWatch {
				a.main.Hide()
			}
		})
		toggle := func() {
			if a.main.IsVisible() {
				a.hide()
			} else {
				a.show()
			}
		}
		tray.OnClick(toggle)
		tray.OnRightClick(toggle)
	}
}

func (a *application) show() {
	if a.list != nil && a.model.Control.State().Prompt != nil && a.list.IsVisible() {
		a.list.Show()
		return
	}
	if a.tray != nil {
		// AppKit also sends status-item actions for keyboard activation.
		// In that case MyGo can report the cursor location as the clicked
		// item's frame. Only remember frames that lie on a menu bar.
		anchor, display, ok := menuAnchor(a.tray.Bounds(), a.anchor, mygo.Screen.Displays())
		if !ok {
			a.main.Center()
		} else {
			a.anchor = anchor
			pos := panelPosition(anchor, display.WorkArea, a.main.Bounds())
			a.main.SetPosition(pos.X, pos.Y)
		}
	}
	a.main.Show()
	if a.model.Control.State().Can(client.Refresh) {
		a.model.Control.Request(client.Refresh, "")
	}
}

func (a *application) hide() {
	if a.model.Control.State().Prompt != nil {
		a.model.Control.Cancel()
		return
	}
	if a.tray != nil {
		a.main.Hide()
	} else {
		mygo.App.Quit()
	}
}

func (a *application) openList() {
	if a.model.Control.State().Locked() {
		return
	}
	if a.tray != nil {
		a.main.Hide()
	}
	if a.list == nil {
		a.list = mygo.NewWindow(mygo.WindowOptions{
			Title: "Clatch", Hidden: true, Width: 568, Height: 554, MinWidth: 472, MinHeight: 466,
			Content: ui.View(a.model.Whitelist),
		})
		a.interceptClose(a.list, a.list.Hide)
		a.list.OnHide(a.cancelListFocus)
		a.list.OnMinimize(a.cancelListFocus)
		a.sync(a.model.Control.State())
	}
	if a.list.IsMinimized() {
		a.list.Restore()
	}
	a.list.Show()
	a.model.Control.Request(client.List, "")
}

func (a *application) openLog() {
	if a.model.Control.State().Locked() {
		return
	}
	if a.tray != nil {
		a.main.Hide()
	}
	if a.logWindow == nil {
		a.blocks = desktop.NewBlockView(a.model)
		a.logWindow = mygo.NewWindow(mygo.WindowOptions{
			Title: "Clatch", Hidden: true, Width: 800, Height: 586, MinWidth: 620, MinHeight: 492,
			Content: ui.View(a.blocks.View),
		})
		a.interceptClose(a.logWindow, a.logWindow.Hide)
		a.logWindow.OnHide(a.blocks.Close)
		mygo.App.OnWillQuit(func(*mygo.QuitEvent) { a.blocks.Close() })
		a.sync(a.model.Control.State())
	}
	if a.logWindow.IsMinimized() {
		a.logWindow.Restore()
	}
	visible := a.logWindow.IsVisible()
	a.logWindow.Show()
	if !visible {
		a.blocks.Log.Start()
	}
}

func (a *application) sync(s client.State) {
	a.scheduleExpiryCheck(s)
	if a.logWindow != nil {
		a.logWindow.SetTitle("Clatch · " + i18n.Locale(s.IsChinese()).BlockLog())
	}
	if a.list == nil {
		return
	}
	a.list.SetTitle("Clatch · " + i18n.Locale(s.IsChinese()).Whitelist())
	// The system authorization panel can send an accessory app behind the
	// previous application. Return only to the still-open requesting window.
	if a.finishListAuthorization(s.Busy) && !a.quitting && !mygo.App.IsHidden() &&
		a.list.IsVisible() && !a.list.IsMinimized() && !a.main.IsFocused() &&
		(!a.list.IsFocused() || !mygo.App.IsActive()) {
		a.list.Focus()
	}
}

func (a *application) stopExpiryCheck() {
	if a.expiryCheck != nil {
		a.expiryCheck.Stop()
		a.expiryCheck = nil
	}
}

func expiryCheckAt(s client.State) time.Time {
	if s.Status.State != "paused" || !s.Can(client.Refresh) {
		return time.Time{}
	}
	end, err := time.Parse(time.RFC3339, s.Status.ExpiresAt)
	// Allow a default watch tick and the timer's whole-second rounding.
	check := end.Add(4 * time.Second)
	if err != nil || !s.Updated.Before(check) {
		return time.Time{}
	}
	return check
}

// Re-read once after the watchdog has had a chance to restore protection.
func (a *application) scheduleExpiryCheck(s client.State) {
	a.stopExpiryCheck()
	check := expiryCheckAt(s)
	if check.IsZero() || !a.main.IsVisible() {
		return
	}
	a.expiryCheck = time.AfterFunc(time.Until(check), func() {
		Dispatch(func() {
			if !a.quitting && a.main.IsVisible() && expiryCheckAt(a.model.Control.State()).Equal(check) {
				a.model.Control.Request(client.Refresh, "")
			}
		})
	})
}

func (a *application) cancelListFocus() { a.listAuthorization = false }

func (a *application) finishListAuthorization(busy client.Action) bool {
	wasPending := a.listAuthorization
	a.listAuthorization = busy == client.Add || busy == client.Delete || busy == client.ApplyGeoIP
	return wasPending && busy == client.Idle
}

func menuAnchor(current, previous mygo.Rectangle, displays []mygo.Display) (mygo.Rectangle, mygo.Display, bool) {
	for _, r := range []mygo.Rectangle{current, previous} {
		if r.Width <= 0 || r.Height <= 0 {
			continue
		}
		x, y := r.X+r.Width/2, r.Y+r.Height/2
		for _, d := range displays {
			if x >= d.Bounds.X && x < d.Bounds.X+d.Bounds.Width &&
				y >= d.Bounds.Y && y < max(d.WorkArea.Y, d.Bounds.Y+r.Height) {
				return r, d, true
			}
		}
	}
	return mygo.Rectangle{}, mygo.Display{}, false
}

func panelPosition(anchor, area, panel mygo.Rectangle) mygo.Point {
	x := anchor.X + (anchor.Width-panel.Width)/2
	y := anchor.Y + anchor.Height + 5
	return mygo.Point{
		X: max(area.X, min(x, area.X+area.Width-panel.Width)),
		Y: max(area.Y, min(y, area.Y+area.Height-panel.Height)),
	}
}
