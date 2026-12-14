//go:build darwin || (linux && !android && (amd64 || arm64))

package shell

import (
	"clatch-gateway/apps/desktop/assets"
	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/apps/desktop/internal/wintray"
	"clatch-gateway/internal/client"
	"github.com/egoist/mygo"
)

type platformTray struct {
	icon *mygo.Tray
	menu wintray.Menu
	used bool
}

func (a *application) readyTray() error {
	tray, err := mygo.NewTray(mygo.TrayOptions{ID: "clatch", Icon: assets.Mark, ToolTip: "Clatch"})
	if err != nil {
		return err
	}
	tray.SetVisible(true)
	a.tray.icon = tray
	return nil
}

func (a *application) closeTray() {
	if icon := a.tray.icon; icon != nil {
		a.tray = platformTray{}
		icon.Destroy()
	}
}

func (a *application) updateTray(st client.State, l i18n.Locale) {
	menu := trayMenu(st, l)
	icon := a.tray.icon
	if icon == nil || a.tray.menu == menu {
		return
	}
	a.tray.menu = menu
	item := func(label string, action wintray.Action, disabled bool) *mygo.MenuItem {
		return &mygo.MenuItem{Label: label, Disabled: disabled, Click: func(*mygo.MenuItem, *mygo.Window) {
			if a.tray.icon != icon {
				return
			}
			a.tray.used = true
			if action == wintray.Pause && menu.Paused != a.model.Control.State().Status.CanResume {
				return
			}
			a.handle(action)
		}}
	}
	items := []*mygo.MenuItem{
		item(menu.Show, wintray.Show, false), {Type: mygo.MenuItemSeparator},
		item(menu.Check, wintray.Check, menu.CheckDisabled),
		item(menu.Pause, wintray.Pause, menu.PauseDisabled),
		item(menu.Whitelist, wintray.Whitelist, menu.Busy),
	}
	if !st.Linux {
		items = append(items, item(menu.Log, wintray.BlockLog, menu.Busy))
	}
	items = append(items, item(menu.Settings, wintray.Settings, menu.Busy), &mygo.MenuItem{Type: mygo.MenuItemSeparator}, item(menu.Quit, wintray.Quit, menu.Busy))
	icon.SetMenu(mygo.NewMenu(items))
}
