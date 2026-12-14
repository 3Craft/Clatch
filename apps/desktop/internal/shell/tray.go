//go:build darwin || (windows && (amd64 || arm64)) || (linux && !android && (amd64 || arm64))

package shell

import (
	"clatch-gateway/apps/desktop/internal/i18n"
	desktop "clatch-gateway/apps/desktop/internal/ui"
	"clatch-gateway/apps/desktop/internal/wintray"
	"clatch-gateway/internal/client"
	"github.com/egoist/mygo"
)

func trayMenu(s client.State, l i18n.Locale) wintray.Menu {
	_, err := client.Minutes(s.MinutesText)
	title := l.Open() + " · " + l.Status(s)
	if !s.Score.Checked.IsZero() {
		title += " · IP " + l.ScoreLabel(s.Score) + " " + s.Score.ScoreText()
	}
	if s.Recovery != nil && s.Recovery.Alert {
		title += l.Text(" · Network warning", " · 网络警告")
	}
	return wintray.Menu{
		Show: title, Whitelist: l.Whitelist(), Log: l.BlockLog(), Quit: l.Quit(),
		Check: l.Text("Check connection", "检查连接"), Settings: l.Text("Settings", "设置"),
		CheckDisabled: !s.Can(client.CheckConnection),
		Pause:         l.PauseLabel(s.Status.CanResume), Busy: s.Locked(), Paused: s.Status.CanResume,
		PauseDisabled: (!s.Can(client.Pause) || err != nil) && !s.Can(client.Resume),
	}
}

func (a *application) handle(action wintray.Action) {
	if a.quitting || a.main == nil {
		return
	}
	c := a.model.Control
	s := c.State()
	switch action {
	case wintray.Show, wintray.Lost:
		a.show()
		if action == wintray.Show && s.Can(client.Refresh) && !s.Edited() && s.Problem == nil && !s.Linux {
			c.Request(client.Refresh, "")
		}
	case wintray.Quit:
		if !s.Locked() {
			mygo.App.Quit()
		}
	case wintray.Whitelist:
		a.show()
		a.model.Navigate(desktop.Addresses)
	case wintray.BlockLog:
		a.openLog()
	case wintray.Check:
		a.show()
		a.model.Navigate(desktop.Diagnostics)
		c.Request(client.CheckConnection, "")
	case wintray.Settings:
		a.show()
		a.model.Navigate(desktop.Settings)
	case wintray.Pause:
		a.show()
		if s.Status.CanResume {
			c.Request(client.Resume, "")
		} else {
			c.Request(client.Pause, "")
		}
	}
}
