// Package updater installs verified releases without changing protection.
package updater

import (
	"os"

	"clatch-gateway/internal/desktopupdate"
)

type Updater struct {
	desktopupdate.Source
}

func New() Updater {
	return Updater{desktopupdate.Source{Transport: transport()}}
}

func (Updater) Install(r desktopupdate.Release, data []byte) error {
	if !r.NewerThan(desktopupdate.Version) {
		return desktopupdate.ErrRelease
	}
	exe, err := os.Executable()
	if err != nil {
		return desktopupdate.ErrLocation
	}
	return install(exe, r, data)
}
