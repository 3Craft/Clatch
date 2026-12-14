package shell

func (a *application) canHide() bool {
	return a.tray.icon != nil && a.tray.icon.Visible()
}
