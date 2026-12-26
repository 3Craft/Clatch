package updater

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/client/winhost"
	"clatch-gateway/internal/desktopupdate"
	"clatch-gateway/internal/system"
	"golang.org/x/sys/windows"
)

func transport() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		if os.Getenv("HTTPS_PROXY") != "" || os.Getenv("NO_PROXY") != "" {
			return http.ProxyFromEnvironment(req)
		}
		return winhost.LocalProxy(), nil
	}
	return t
}

func install(exe string, _ desktopupdate.Release, data []byte) error {
	// Never relaunch a portable, user-writable program across a UAC boundary.
	if windows.GetCurrentProcessToken().IsElevated() || !filepath.IsAbs(exe) || !strings.EqualFold(filepath.Ext(exe), ".exe") {
		return desktopupdate.ErrLocation
	}
	if info, err := os.Lstat(exe); err != nil || !info.Mode().IsRegular() {
		return desktopupdate.ErrLocation
	}
	if err := desktopupdate.CheckBinary(bytes.NewReader(data), "clatch-gateway/apps/desktop"); err != nil {
		return err
	}
	return replaceEXE(exe, data, move)
}

// Moving a running image aside is allowed on Windows. Scanner locks can
// briefly prevent a rename. Never replace an intervening file.
func move(from, to string) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	for i := 0; i < 20; i++ {
		err = windows.MoveFileEx(src, dst, windows.MOVEFILE_WRITE_THROUGH)
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

func replaceEXE(exe string, data []byte, rename func(string, string) error) error {
	dir, err := os.MkdirTemp(filepath.Dir(exe), ".clatch-previous-"+desktopupdate.Version+"-")
	if err != nil {
		return desktopupdate.ErrLocation
	}
	next := filepath.Join(dir, "update.tmp")
	previous := filepath.Join(dir, filepath.Base(exe))
	defer func() {
		os.Remove(next)
		os.Remove(dir) // only when empty, never remove a backup
	}()
	if err := system.WriteAtomic(next, data, 0700); err != nil {
		return desktopupdate.ErrInstall
	}
	if err := rename(exe, previous); err != nil {
		return desktopupdate.ErrLocation
	}
	if err := rename(next, exe); err != nil {
		return errors.Join(desktopupdate.ErrInstall, rename(previous, exe))
	}
	return nil
}
