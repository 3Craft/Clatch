//go:build darwin || (windows && (amd64 || arm64)) || (linux && !android && (amd64 || arm64))

// Package shell connects the native desktop windows and tray to one controller.
package shell

import (
	"log"
	"os"
	"time"

	"clatch-gateway/apps/desktop/assets"
	"clatch-gateway/apps/desktop/internal/i18n"
	desktop "clatch-gateway/apps/desktop/internal/ui"
	"clatch-gateway/apps/desktop/internal/updater"
	"clatch-gateway/internal/client"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

type application struct {
	model                       *desktop.Model
	main, logWindow             *mygo.Window
	tray                        platformTray
	quitting, listAuthorization bool
	expiryCheck                 *time.Timer
	lastState                   string
	lastScoreAlert              string
	lastRetry                   bool
}

func Dispatch(fn func()) { mygo.RunOnMain(fn) }

func Run(c *client.Controller) error {
	defer c.Close()
	name := "Clatch"
	if c.State().Admin {
		// UAC launches a separate instance. Never accept a command from another process.
		name += " (Administrator)"
	}
	app := mygo.App
	app.SetName(name)
	if !app.RequestSingleInstanceLock() {
		return nil
	}
	c.SetUpdater(updater.New())
	a := &application{model: desktop.New(c)}
	if len(os.Args) == 2 && os.Args[1] == "--clatch-updated="+c.State().AppUpdate.Current {
		a.model.JustUpdated = true
		a.model.Navigate(desktop.Settings)
	}
	a.bindPreferences()
	a.model.Quit, a.model.OpenLog = app.Quit, a.openLog
	a.model.ReleaseNotes = func() {
		if err := mygo.Shell.OpenExternal(c.State().AppUpdate.Release.NotesURL()); err != nil {
			log.Print(err)
		}
	}
	a.model.Guide = func() {
		st := c.State()
		lang := ""
		if st.IsChinese() {
			lang = ".zh_CN"
		}
		section := "windows-desktop"
		if st.Mac {
			section = "macos-menu"
		} else if st.Linux {
			section = "linux-desktop"
		}
		if err := mygo.Shell.OpenExternal("https://github.com/3Craft/Clatch/blob/main/docs/guide" + lang + ".md#" + section); err != nil {
			log.Print(err)
		}
	}
	app.OnSecondInstance(func(_ []string, _ string) { a.show() })
	app.OnActivate(func(visible bool) {
		if !visible || a.main != nil && a.main.IsMinimized() {
			a.show()
		}
	})
	app.OnNotificationClick(func(id string) {
		if id == "clatch.guard" {
			a.show()
		}
	})
	app.OnBeforeQuit(func(e *mygo.QuitEvent) {
		st := c.State()
		if a.model.SavingScoreKeys() {
			e.PreventDefault()
			a.show()
			return
		}
		if st.Busy != client.Idle || st.Prompt != nil {
			e.PreventDefault()
			c.Cancel()
			a.show()
			return
		}
		if st.Can(client.ConfirmQuit) {
			e.PreventDefault()
			a.show()
			c.Request(client.ConfirmQuit, "")
			return
		}
		a.quitting = true
	})
	app.OnQuitCanceled(func() { a.quitting = false })
	app.WhenReady(func() {
		o := a.model.Options.Peek()
		if !c.State().Admin {
			o.Login = app.OpenAtLogin()
			a.model.Options.Set(o)
		}
		if o.ShowTrayIcon {
			if err := a.readyTray(); err != nil {
				log.Print(err)
				a.model.OptionsError.Set(err.Error())
			}
		}
		opts := mainOptions(c.State(), o, a.model.Panel)
		opts.Hidden = app.WasOpenedAtLogin() && a.canHide()
		a.main = mygo.NewWindow(opts)
		a.icon(a.main)
		a.interceptClose(a.main, a.hide)
		a.main.OnHide(func() {
			a.cancelListFocus()
			a.syncDock()
		})
		a.main.OnMinimize(a.cancelListFocus)
		if opts.Hidden {
			a.syncDock()
		}
		app.OnWillQuit(func(*mygo.QuitEvent) {
			a.closeTray()
			a.stopExpiryCheck()
			a.model.Blocks.Close()
		})
		c.Observe(func(s client.State) {
			a.model.Update(s)
			a.sync(s)
			if s.Exit && s.AppUpdate.Installed {
				app.Relaunch("--clatch-updated=" + s.AppUpdate.Release.Tag)
			} else if s.Exit {
				app.Quit()
			}
		})
		a.bindScoreKeychain()
		if c.State().Problem == nil {
			c.Request(client.Refresh, "")
		}
	})
	return app.Run()
}

func mainOptions(st client.State, o desktop.Options, view func()) mygo.WindowOptions {
	opts := mygo.WindowOptions{
		Title: "Clatch", Width: 960, Height: 710, MinWidth: 760, MinHeight: 580,
		TitleBarStyle: mygo.TitleBarHidden, TitleBarHeight: desktop.BarHeight,
		SkipTaskbar: !st.Mac && o.HideDockIcon,
		Content:     ui.View(view),
	}
	if st.Mac {
		opts.TrafficLightPosition = &mygo.Point{X: 18, Y: desktop.BarHeight/2 - 7}
	}
	return opts
}

func (a *application) icon(w *mygo.Window) {
	if !a.model.Control.State().Mac {
		if err := w.SetIcon(assets.Mark); err != nil {
			log.Print(err)
		}
	}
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

func (a *application) presentMain() {
	if a.main == nil || a.quitting {
		return
	}
	if a.main.IsMinimized() {
		a.main.Restore()
	}
	a.main.Show()
	a.main.Focus()
}

func (a *application) show() {
	if a.main == nil || a.quitting {
		return
	}
	a.syncDockForShow()
	a.presentMain()
}

func (a *application) hide() {
	if a.model.Control.State().Prompt != nil {
		a.model.Control.Cancel()
		return
	}
	if a.canHide() {
		a.main.Hide()
		return
	}
	mygo.App.Quit()
}

func (a *application) openLog() {
	st := a.model.Control.State()
	if st.Locked() || st.Linux {
		return
	}
	skipTaskbar := st.Windows() && a.model.Options.Peek().HideDockIcon
	if a.logWindow == nil {
		v := a.model.Blocks
		a.logWindow = mygo.NewWindow(mygo.WindowOptions{
			Title:       "Clatch · " + i18n.Locale(st.IsChinese()).BlockLog(),
			SkipTaskbar: skipTaskbar,
			Hidden:      true, Width: 800, Height: 586, MinWidth: 620, MinHeight: 492, Content: ui.View(v.View),
		})
		a.icon(a.logWindow)
		a.interceptClose(a.logWindow, a.logWindow.Hide)
		a.logWindow.OnHide(func() {
			v.Close()
			a.syncDock()
		})
	}
	a.syncDockForShow()
	if a.logWindow.IsMinimized() {
		a.logWindow.Restore()
	}
	visible := a.logWindow.IsVisible()
	a.logWindow.Show()
	if !visible {
		// Apply any taskbar change made while the log was hidden.
		if st.Windows() {
			a.logWindow.SetSkipTaskbar(skipTaskbar)
		}
		a.model.Blocks.Log.Start()
	}
}

func (a *application) sync(s client.State) {
	l := i18n.Locale(s.IsChinese())
	if a.logWindow != nil {
		a.logWindow.SetTitle("Clatch · " + l.BlockLog())
	}
	a.updateTray(s, l)
	a.scheduleExpiryCheck(s)
	a.notify(s, l)
	if a.finishListAuthorization(s.Busy) && s.Mac && !a.quitting && !mygo.App.IsHidden() &&
		a.main.IsVisible() && !a.main.IsMinimized() && (!a.main.IsFocused() || !mygo.App.IsActive()) {
		a.main.Focus()
	}
}

func (a *application) cancelListFocus() { a.listAuthorization = false }
func (a *application) finishListAuthorization(busy client.Action) bool {
	previous := a.listAuthorization
	a.listAuthorization = busy == client.Add || busy == client.Delete || busy == client.ApplyGeoIP
	return previous && busy == client.Idle
}

func (a *application) stopExpiryCheck() {
	if a.expiryCheck != nil {
		a.expiryCheck.Stop()
		a.expiryCheck = nil
	}
}

func expiryCheckAt(s client.State) time.Time {
	if (s.Status.State != "paused" && s.Status.State != "pending") || !s.Can(client.Refresh) {
		return time.Time{}
	}
	end, err := time.Parse(time.RFC3339, s.Status.ExpiresAt)
	check := end.Add(4 * time.Second)
	if err != nil || !s.Updated.Before(check) {
		return time.Time{}
	}
	return check
}

// A hidden window still owns a tray. Expiry alone never proves recovery.
func (a *application) scheduleExpiryCheck(s client.State) {
	a.stopExpiryCheck()
	check := expiryCheckAt(s)
	if check.IsZero() {
		return
	}
	a.expiryCheck = time.AfterFunc(time.Until(check), func() {
		Dispatch(func() {
			if !a.quitting && expiryCheckAt(a.model.Control.State()).Equal(check) {
				a.model.Control.Request(client.Refresh, "")
			}
		})
	})
}
