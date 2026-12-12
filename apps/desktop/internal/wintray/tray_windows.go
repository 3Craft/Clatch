//go:build windows && (amd64 || arm64)

package wintray

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmTray = 0x8002 + iota // WM_APP + 2
	wmProbe
	wmStop
)

var (
	user32      = windows.NewLazySystemDLL("user32.dll")
	postMessage = user32.NewProc("PostMessageW")
	sendTimeout = user32.NewProc("SendMessageTimeoutW")
	defProc     = user32.NewProc("DefWindowProcW")
	owners      sync.Map // HWND -> *owner, removed before destroying the window
)

// Tray's public methods may run on the GUI thread. The hidden owner window
// and all Shell_NotifyIcon calls stay on one independent OS thread.
type Tray struct {
	hwnd    uintptr
	menu    atomic.Pointer[Menu]
	closing atomic.Bool
	done    chan struct{}
}

// New registers the icon before returning. The callback runs outside the
// message pump and may safely marshal work to the GUI thread or call Close.
func New(iconPNG []byte, callback func(Action)) (*Tray, error) {
	return newTray(iconPNG, callback, notifyIcon)
}

func newTray(png []byte, callback func(Action), notify func(uintptr, uintptr, uintptr) bool) (*Tray, error) {
	if callback == nil {
		return nil, errors.New("missing notification icon callback")
	}
	t := &Tray{done: make(chan struct{})}
	ready := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(t.done)
		if err := t.run(png, callback, notify, ready); err != nil {
			ready <- err
		}
	}()
	if err := <-ready; err != nil {
		return nil, err
	}
	return t, nil
}

func (t *Tray) SetMenu(menu Menu) {
	t.menu.Store(&menu)
}

func (t *Tray) Available() bool {
	if t.closing.Load() {
		return false
	}
	var result uintptr
	// SMTO_BLOCK | SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT. If Explorer or
	// the owner thread is unresponsive, leave the main window reachable.
	ok, _, _ := sendTimeout.Call(t.hwnd, wmProbe, 0, 0, 0x23, 1000, uintptr(unsafe.Pointer(&result)))
	return ok != 0 && result == 1 && !t.closing.Load()
}

func (t *Tray) Close() {
	if !t.closing.Swap(true) {
		postMessage.Call(t.hwnd, wmStop, 0, 0)
	}
	select {
	case <-t.done:
	case <-time.After(2 * time.Second): // A stalled shell must not block application exit.
	}
}

type owner struct {
	*Tray
	registration
	taskbarCreated uintptr
	callback       func(Action)
	menuOpen       bool
}

type windowClass struct{ atom, instance uintptr }

// Register one class and callback per process. NewCallback thunks live for
// the process lifetime, so never capture per-tray state inside a new thunk.
var registerClass = sync.OnceValues(func() (windowClass, error) {
	instance, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
	if instance == 0 {
		return windowClass{}, err
	}
	name, _ := windows.UTF16PtrFromString("Clatch.Desktop.NotificationIcon")
	class := struct { // WNDCLASSEXW
		size, style                        uint32
		proc                               uintptr
		classExtra, windowExtra            int32
		instance, icon, cursor, background uintptr
		menuName, className                *uint16
		smallIcon                          uintptr
	}{proc: windows.NewCallback(windowProc), instance: instance, className: name}
	class.size = uint32(unsafe.Sizeof(class))
	atom, _, err := user32.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&class)))
	if atom == 0 {
		return windowClass{}, err
	}
	return windowClass{uintptr(uint16(atom)), instance}, nil
})

func (t *Tray) run(png []byte, callback func(Action), notify func(uintptr, uintptr, uintptr) bool, ready chan<- error) error {
	icon, err := createIcon(png)
	if err != nil {
		return fmt.Errorf("create notification icon: %w", err)
	}
	defer user32.NewProc("DestroyIcon").Call(icon)
	class, err := registerClass()
	if err != nil {
		return fmt.Errorf("register notification window class: %w", err)
	}
	// A hidden top-level WS_POPUP | WS_EX_TOOLWINDOW receives the taskbar
	// recreation broadcast. A message-only HWND does not.
	hwnd, _, err := user32.NewProc("CreateWindowExW").Call(0x80, class.atom, 0, 0x80000000, 0, 0, 0, 0, 0, 0, class.instance, 0)
	if hwnd == 0 {
		return fmt.Errorf("create notification window: %w", err)
	}
	defer user32.NewProc("DestroyWindow").Call(hwnd)
	t.hwnd = hwnd
	name, _ := windows.UTF16PtrFromString("TaskbarCreated")
	restart, _, err := user32.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(name)))
	if restart == 0 {
		return fmt.Errorf("register TaskbarCreated: %w", err)
	}
	// Permit only the tray callback and Explorer's restart broadcast from
	// a lower integrity process when the desktop is elevated.
	for _, msg := range []uintptr{wmTray, restart} {
		ok, _, err := user32.NewProc("ChangeWindowMessageFilterEx").Call(hwnd, msg, 1, 0) // MSGFLT_ALLOW
		if ok == 0 {
			return fmt.Errorf("enable notification window message %#x: %w", msg, err)
		}
	}
	o := &owner{Tray: t, taskbarCreated: restart, callback: callback}
	o.notify = func(command uintptr) bool { return notify(hwnd, icon, command) }
	if !o.ensure() {
		return errors.New("Windows could not register the Clatch notification icon")
	}
	defer o.notify(nimDelete)
	owners.Store(hwnd, o)
	defer owners.Delete(hwnd)
	ready <- nil

	getMessage := user32.NewProc("GetMessageW")
	dispatch := user32.NewProc("DispatchMessageW")
	var msg struct { // MSG
		hwnd           uintptr
		message        uint32
		wParam, lParam uintptr
		time           uint32
		pt             point
		private        uint32
	}
	for {
		ok, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ok) <= 0 {
			if !t.closing.Swap(true) {
				go callback(Lost)
			}
			return nil
		}
		dispatch.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func windowProc(hwnd, msg, w, l uintptr) uintptr {
	if value, ok := owners.Load(hwnd); ok {
		o := value.(*owner)
		switch msg {
		case wmStop, 0x10: // WM_CLOSE
			if o.menuOpen {
				user32.NewProc("EndMenu").Call()
			}
			user32.NewProc("PostQuitMessage").Call(0)
			return 0
		case wmProbe, o.taskbarCreated:
			wasRegistered := o.registered
			if o.ensure() {
				return 1
			}
			if wasRegistered && !o.closing.Load() {
				go o.callback(Lost)
			}
			return 0
		case wmTray:
			if !o.menuOpen && !o.closing.Load() {
				o.handle(o.event(w, l))
			}
			return 0
		}
	}
	result, _, _ := defProc.Call(hwnd, msg, w, l)
	return result
}

func (o *owner) handle(action Action) {
	if action == openMenu {
		labels := o.menu.Load()
		if labels == nil {
			go o.callback(Show)
			return
		}
		o.menuOpen = true
		action = popup(o.hwnd, *labels)
		o.menuOpen = false
		if action == 0 && o.registered {
			o.notify(nimSetFocus)
		}
		if !o.menu.Load().accepts(action, *labels) {
			return
		}
	}
	if action != 0 && !o.closing.Load() {
		go o.callback(action)
	}
}
