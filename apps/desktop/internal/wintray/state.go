// Package wintray owns the Windows notification icon independently of the
// desktop renderer. Its window and menu run on a dedicated message thread.
package wintray

type Action int

const (
	Show Action = iota + 1
	Whitelist
	BlockLog
	Pause
	Quit
	Lost
	openMenu
	Check
	Settings
)

type Menu struct {
	Show, Whitelist, Log, Pause, Quit, Check, Settings string
	CheckDisabled                                      bool
	Busy, Paused, PauseDisabled                        bool
}

func (m Menu) enabled(action Action) bool {
	switch action {
	case Show:
		return true
	case Check:
		return !m.Busy && !m.CheckDisabled
	case Whitelist, BlockLog, Settings:
		return !m.Busy
	case Pause:
		return !m.Busy && !m.PauseDisabled
	case Quit:
		return !m.Busy
	default:
		return false
	}
}

// A session may have resumed while a menu was open. Never reinterpret
// a Resume click as a fresh Pause request, even if both are enabled.
func (m Menu) accepts(action Action, shown Menu) bool {
	return shown.enabled(action) && m.enabled(action) && (action != Pause || shown.Paused == m.Paused)
}

const (
	trayID        = 1
	nimAdd        = 0
	nimModify     = 1
	nimDelete     = 2
	nimSetFocus   = 3
	nimSetVersion = 4
)

// Each window owns exactly one icon. Re-check registration before hiding
// the main window. Shell_NotifyIconGetRect is for positioning only: an icon
// in the overflow area may not have a visible rectangle.
type registration struct {
	notify         func(uintptr) bool
	registered, v4 bool
}

func (r *registration) ensure() bool {
	if r.registered && r.notify(nimModify) {
		return true
	}
	r.registered = r.notify(nimAdd)
	r.v4 = r.registered && r.notify(nimSetVersion)
	return r.registered
}

func (r *registration) event(w, l uintptr) Action {
	if !r.registered {
		return 0
	}
	if r.v4 {
		if uint16(l>>16) != trayID {
			return 0
		}
		switch uint16(l) {
		case 0x202, 0x400, 0x401: // WM_LBUTTONUP, NIN_SELECT, NIN_KEYSELECT
			return Show
		case 0x7b: // WM_CONTEXTMENU
			return openMenu
		}
	} else if w == trayID {
		switch l {
		case 0x202: // WM_LBUTTONUP
			return Show
		case 0x205: // WM_RBUTTONUP
			return openMenu
		}
	}
	return 0
}
