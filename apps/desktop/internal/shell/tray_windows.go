//go:build windows && (amd64 || arm64)

package shell

import (
	"log"

	"clatch-gateway/apps/desktop/assets"
	"clatch-gateway/apps/desktop/internal/i18n"
	desktop "clatch-gateway/apps/desktop/internal/ui"
	"clatch-gateway/apps/desktop/internal/wintray"
	"clatch-gateway/internal/client"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

type application struct {
	model    *desktop.Model
	main     *mygo.Window
	tray     *wintray.Tray
	quitting bool
}

func (a *application) ready() {
	a.main = mygo.NewWindow(mygo.WindowOptions{
		Title: "Clatch", Width: 890, Height: 680, MinWidth: 555, MinHeight: 655,
		Content: ui.View(a.model.Desktop),
	})
	if err := a.main.SetIcon(assets.Mark); err != nil {
		log.Print(err)
	}
	tray, err := wintray.New(assets.Mark, func(action wintray.Action) { Dispatch(func() { a.handle(action) }) })
	if err != nil {
		log.Print(err)
	} else {
		a.tray = tray
		mygo.App.OnWillQuit(func(*mygo.QuitEvent) { a.tray.Close() })
	}
	a.interceptClose(a.main, a.hide)
	a.main.OnMinimize(func() {
		if a.tray != nil && a.tray.Available() {
			a.main.Hide()
		}
	})
}

func (a *application) sync(s client.State) {
	l := i18n.Locale(s.IsChinese())
	a.main.SetTitle("Clatch · " + l.Title())
	if a.tray != nil {
		_, minutesErr := client.Minutes(s.MinutesText)
		canPause := s.Can(client.Pause) && minutesErr == nil
		a.tray.SetMenu(wintray.Menu{
			PauseDisabled: !canPause && !s.Can(client.Resume),
			Show:          l.Open(), Whitelist: l.Manage(), Pause: l.PauseLabel(s.Status.CanResume), Quit: l.Quit(),
			Busy: s.Locked(), Paused: s.Status.CanResume,
		})
	}
}

func (a *application) hide() {
	if a.model.Control.State().Prompt != nil {
		a.model.Control.Cancel()
		return
	}
	if a.tray != nil && a.tray.Available() {
		a.main.Hide()
		return
	}
	// Without a reachable tray the close button must still allow exit.
	mygo.App.Quit()
}
func (a *application) show() {
	if a.main.IsMinimized() {
		a.main.Restore()
	}
	a.main.Show()
}

func (a *application) handle(action wintray.Action) {
	if a.quitting {
		return
	}
	c := a.model.Control
	state := c.State()
	switch action {
	case wintray.Show, wintray.Lost:
		a.show()
	case wintray.Quit:
		if !state.Locked() {
			mygo.App.Quit()
		}
	case wintray.Whitelist:
		a.show()
		if state.CanEdit() {
			a.model.FocusQuery()
		}
	case wintray.Pause:
		a.show()
		if state.Status.CanResume {
			c.Request(client.Resume, "")
		} else {
			c.Request(client.Pause, "")
		}
	}
}
