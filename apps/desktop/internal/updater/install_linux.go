package updater

import (
	"clatch-gateway/internal/client/linuxcli"
	"clatch-gateway/internal/desktopupdate"
)

func install(exe string, r desktopupdate.Release, data []byte) error {
	if exe != "/usr/local/bin/clatch-desktop" {
		return desktopupdate.ErrLocation
	}
	return linuxcli.UpdateDesktop(r.Tag, data)
}
