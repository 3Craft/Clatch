//go:build darwin || (windows && (amd64 || arm64)) || (linux && !android && (amd64 || arm64))

package shell

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"

	"clatch-gateway/apps/desktop/internal/i18n"
	desktop "clatch-gateway/apps/desktop/internal/ui"
	"clatch-gateway/internal/client"
	"clatch-gateway/internal/system"
	"github.com/egoist/mygo"
)

func readOptions(path string) (desktop.Options, error) {
	defaults := desktop.DefaultOptions()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return defaults, nil
	}
	if err != nil {
		return defaults, err
	}
	// Older files omit ShowTrayIcon. An explicit false must survive a reload.
	o := defaults
	if err := json.Unmarshal(data, &o); err != nil {
		return defaults, err
	}
	switch o.Theme {
	case "dark", "light", "system":
	default:
		o.Theme = "system"
	}
	return o, nil
}

func writeOptions(path string, o desktop.Options) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return system.WriteJSONAtomic(path, o, 0600)
}

func (a *application) bindPreferences() {
	m := a.model
	m.Reveal = a.show
	dir, dirErr := os.UserConfigDir()
	path := filepath.Join(dir, "Clatch", "appearance.json")
	o := m.Options.Peek()
	if dirErr == nil {
		var err error
		o, err = readOptions(path)
		if err != nil {
			m.OptionsError.Set(err.Error())
		}
	}
	m.Options.Set(o)
	m.Control.ConfigureScore(o.ScoreSettings, client.ScoreKeys{}, false)
	m.Control.ConfigureRecovery(o.Recovery)
	if m.Control.State().Mac {
		// AppKit reads the activation policy when the event loop starts.
		setDockPolicy(o.HideDockIcon)
	}
	mygo.Theme.SetSource(mygo.ThemeSource(o.Theme))
	m.SaveOptions = func(next desktop.Options) error {
		// Each control changes just one setting. Login is never persisted twice.
		prev := m.Options.Peek()
		if next.Login != prev.Login {
			if m.Control.State().Admin {
				return os.ErrPermission
			}
			return mygo.App.SetOpenAtLogin(next.Login)
		}
		if dirErr != nil {
			return dirErr
		}
		return a.saveAppearance(path, prev, next)
	}
}

func shouldHideDock(hidePref, hasVisibleWindow, canHide bool) bool {
	return hidePref || (!hasVisibleWindow && canHide)
}

func setDockPolicy(hidden bool) {
	want := mygo.ActivationPolicyRegular
	if hidden {
		want = mygo.ActivationPolicyAccessory
	}
	if mygo.App.ActivationPolicy() != want {
		mygo.App.SetActivationPolicy(want)
	}
}

func (a *application) hasVisibleWindow() bool {
	return (a.main != nil && a.main.IsVisible()) || (a.logWindow != nil && a.logWindow.IsVisible())
}

func (a *application) syncDock() {
	if a.quitting || a.model == nil || !a.model.Control.State().Mac {
		return
	}
	setDockPolicy(shouldHideDock(a.model.Options.Peek().HideDockIcon, a.hasVisibleWindow(), a.canHide()))
}

func (a *application) syncDockForShow() {
	if a.quitting || a.model == nil || !a.model.Control.State().Mac {
		return
	}
	setDockPolicy(a.model.Options.Peek().HideDockIcon)
}

func (a *application) saveAppearance(path string, prev, next desktop.Options) error {
	// Register before committing an enabled icon, and keep an existing icon
	// until its removal is safely persisted.
	enableTray := !prev.ShowTrayIcon && next.ShowTrayIcon
	if enableTray {
		if err := a.readyTray(); err != nil {
			return err
		}
	}
	if err := writeOptions(path, next); err != nil {
		if enableTray {
			a.closeTray()
		}
		return err
	}
	if enableTray {
		st := a.model.Control.State()
		a.updateTray(st, i18n.Locale(st.IsChinese()))
	} else if prev.ShowTrayIcon && !next.ShowTrayIcon {
		a.closeTray()
	}
	if prev.HideDockIcon != next.HideDockIcon {
		if a.model.Control.State().Mac {
			setDockPolicy(next.HideDockIcon)
			a.presentMain()
		} else {
			a.main.SetSkipTaskbar(next.HideDockIcon)
			if a.logWindow != nil && a.logWindow.IsVisible() {
				a.logWindow.SetSkipTaskbar(next.HideDockIcon)
			}
		}
	}
	if prev.Theme != next.Theme {
		mygo.Theme.SetSource(mygo.ThemeSource(next.Theme))
	}
	return nil
}

func (a *application) notify(st client.State, l i18n.Locale) {
	if st.Busy != client.Idle || st.Prompt != nil || st.Edited() {
		return
	}
	prev, retry := a.lastState, a.lastRetry
	a.lastState, a.lastRetry = st.Status.State, st.Retrying
	previousAlert := a.lastScoreAlert
	a.lastScoreAlert = ""
	if st.Score.Grade == client.ScoreDanger || st.Score.Grade == client.ScoreWarning || st.Score.Unexpected || st.Score.WrongCountry {
		a.lastScoreAlert = l.ScoreLabel(st.Score)
	}
	lastNetwork := a.lastNetworkAlert
	a.lastNetworkAlert = ""
	if st.Recovery != nil && st.Recovery.Alert {
		a.lastNetworkAlert = st.Recovery.Issue()
	}
	if !a.model.Options.Peek().Notify {
		return
	}
	var body string
	switch {
	case st.Retrying && !retry:
		body = l.Text("Protection has not resumed. Clatch is retrying.", "防护尚未恢复，Clatch 正在重试。")
	case (prev == "paused" || prev == "pending" || prev == "healthy") && (st.Status.State == "degraded" || st.Status.State == "" && st.Problem != nil):
		body = l.Text("Please verify the protection rules on this device.", "请重新核验此设备的防护规则。")
	case a.lastNetworkAlert != "" && a.lastNetworkAlert != lastNetwork:
		body = l.Recovery(st.Recovery) + l.Text(" · Open Network recovery", " · 请查看网络自愈")
	case a.lastScoreAlert != "" && previousAlert != a.lastScoreAlert:
		body = l.Text("Exit IP · ", "出口 IP · ") + l.ScoreSummary(st.Score) + l.Text(". See Diagnostics for details.", "，请查看诊断详情。")
	default:
		return
	}
	if err := mygo.NewNotification(mygo.NotificationOptions{ID: "clatch.guard", Title: "Clatch", Body: body}).Show(); err != nil {
		log.Print(err)
	}
}
