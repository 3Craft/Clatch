//go:build windows && (amd64 || arm64)

package shell

import (
	"clatch-gateway/apps/desktop/assets"
	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/apps/desktop/internal/wintray"
	"clatch-gateway/internal/client"
)

// Keep Explorer restart/lost-icon detection and the dedicated message pump.
type platformTray = *wintray.Tray

func (a *application) readyTray() error {
	var tray *wintray.Tray
	var err error
	tray, err = wintray.New(assets.Mark, func(action wintray.Action) {
		Dispatch(func() {
			if a.tray == tray {
				a.handle(action)
			}
		})
	})
	if err != nil {
		return err
	}
	a.tray = tray
	return nil
}

func (a *application) closeTray() {
	if tray := a.tray; tray != nil {
		a.tray = nil
		tray.Close()
	}
}

func (a *application) canHide() bool { return a.tray != nil && a.tray.Available() }
func (a *application) updateTray(st client.State, l i18n.Locale) {
	if a.tray != nil {
		a.tray.SetMenu(trayMenu(st, l))
	}
}
