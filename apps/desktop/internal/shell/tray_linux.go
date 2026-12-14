//go:build linux && !android && (amd64 || arm64)

package shell

// A D-Bus connection alone does not prove the desktop has a notification
// area. Only hide on close once the user has actually reached its menu.
func (a *application) canHide() bool {
	return a.tray.used && a.tray.icon != nil && a.tray.icon.Visible()
}
