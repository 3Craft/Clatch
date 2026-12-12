//go:build darwin || (windows && (amd64 || arm64))

// Package shell owns one desktop process. Its platform windows share a
// controller even when a tray panel closes or an editor is hidden.
package shell

import (
	"log"

	"clatch-gateway/apps/desktop/assets"
	desktop "clatch-gateway/apps/desktop/internal/ui"
	"clatch-gateway/internal/client"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

func Dispatch(fn func()) { mygo.RunOnMain(fn) }

func Run(c *client.Controller) error {
	defer c.Close()
	name := "Clatch"
	if c.State().Admin {
		// The unprivileged instance stays alive during UAC. It must not absorb
		// the administrator's launch. Neither process accepts action arguments.
		name += " (Administrator)"
	}
	app := mygo.App
	app.SetName(name)
	if !app.RequestSingleInstanceLock() {
		return nil
	}
	shell := &application{model: desktop.New(c)}
	if c.State().Mac {
		app.SetActivationPolicy(mygo.ActivationPolicyAccessory)
	}
	shell.model.Quit = app.Quit
	shell.model.Hide = shell.hide
	app.OnSecondInstance(func(_ []string, _ string) {
		if shell.main != nil {
			shell.show()
		}
	})
	app.OnBeforeQuit(func(event *mygo.QuitEvent) {
		s := c.State()
		if s.Busy != client.Idle || s.Prompt != nil {
			event.PreventDefault()
			c.Cancel()
			return
		}
		if s.Can(client.ConfirmQuit) {
			event.PreventDefault()
			shell.show()
			c.Request(client.ConfirmQuit, "")
			return
		}
		shell.quitting = true
	})
	app.OnQuitCanceled(func() { shell.quitting = false })
	app.WhenReady(func() {
		shell.ready()
		c.Observe(func(s client.State) {
			shell.model.Update(s)
			shell.sync(s)
			if s.Exit {
				app.Quit()
			}
		})
		if c.State().Problem == nil && (!c.State().Mac || shell.main.IsVisible()) {
			c.Request(client.Refresh, "")
		}
	})
	return app.Run()
}

func (a *application) interceptClose(win *mygo.Window, hide func()) {
	win.OnClose(func(e *mygo.CloseEvent) {
		if a.quitting {
			return
		}
		e.PreventDefault()
		if a.model.Control.State().Prompt != nil {
			a.model.Control.Cancel()
			return
		}
		hide()
	})
}

func (a *application) openLog() {
	if a.model.Control.State().Locked() {
		return
	}
	if a.model.Control.State().Mac && a.tray != nil {
		a.main.Hide()
	}
	if a.logWindow == nil {
		a.blocks = desktop.NewBlockView(a.model)
		a.logWindow = mygo.NewWindow(mygo.WindowOptions{
			Title: "Clatch", Hidden: true, Width: 800, Height: 586, MinWidth: 620, MinHeight: 492,
			Content: ui.View(a.blocks.View),
		})
		if !a.model.Control.State().Mac {
			if err := a.logWindow.SetIcon(assets.Mark); err != nil {
				log.Print(err)
			}
		}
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
