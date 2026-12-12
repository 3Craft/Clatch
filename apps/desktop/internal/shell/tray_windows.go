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
	model                 *desktop.Model
	main, list, logWindow *mygo.Window
	blocks                *desktop.BlockView
	tray                  *wintray.Tray
	quitting              bool
}

func (a *application) ready() {
	a.model.OpenList = a.openList
	a.model.OpenLog = a.openLog
	a.main = mygo.NewWindow(mygo.WindowOptions{
		Title: "Clatch", Width: 448, Height: 530, DisableResize: true, DisableMaximize: true,
		Content: ui.View(a.model.Panel),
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
		if a.model.Control.State().Prompt == nil && a.tray != nil && a.tray.Available() {
			a.main.Hide()
		}
	})
}

func (a *application) sync(s client.State) {
	l := i18n.Locale(s.IsChinese())
	a.main.SetTitle("Clatch · " + l.Title())
	if a.list != nil {
		a.list.SetTitle("Clatch · " + l.Whitelist())
	}
	if a.logWindow != nil {
		a.logWindow.SetTitle("Clatch · " + l.BlockLog())
	}
	if a.tray != nil {
		_, minutesErr := client.Minutes(s.MinutesText)
		canPause := s.Can(client.Pause) && minutesErr == nil
		a.tray.SetMenu(wintray.Menu{
			PauseDisabled: !canPause && !s.Can(client.Resume),
			Show:          l.Open(), Whitelist: l.Manage(), Log: l.BlockLog(), Pause: l.PauseLabel(s.Status.CanResume), Quit: l.Quit(),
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

func (a *application) openList() {
	if a.model.Control.State().Locked() {
		return
	}
	if a.list == nil {
		a.list = mygo.NewWindow(mygo.WindowOptions{
			Title: "Clatch", Hidden: true, Width: 568, Height: 554, MinWidth: 472, MinHeight: 466,
			Content: ui.View(a.model.Whitelist),
		})
		if err := a.list.SetIcon(assets.Mark); err != nil {
			log.Print(err)
		}
		a.interceptClose(a.list, a.list.Hide)
		a.sync(a.model.Control.State())
	}
	a.showList()
	a.model.FocusQuery()
}

func (a *application) showList() {
	if a.list.IsMinimized() {
		a.list.Restore()
	}
	a.list.Show()
}

func (a *application) show() {
	if a.list != nil && a.model.ListPrompt() {
		a.showList()
		return
	}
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
		if action == wintray.Show && state.Can(client.Refresh) && !state.Edited() && state.Problem == nil {
			c.Request(client.Refresh, "")
		}
	case wintray.Quit:
		if !state.Locked() {
			mygo.App.Quit()
		}
	case wintray.Whitelist:
		a.openList()
	case wintray.BlockLog:
		a.openLog()
	case wintray.Pause:
		a.show()
		if state.Status.CanResume {
			c.Request(client.Resume, "")
		} else {
			c.Request(client.Pause, "")
		}
	}
}
