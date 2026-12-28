//go:build windows && (amd64 || arm64)

package winhost

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/winguard"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var _ client.Windows = (*Host)(nil)

func New() *Host {
	return &Host{
		configPath:       configPath,
		roamingConfigDir: os.UserConfigDir,
		executable:       os.Executable,
		proxyServer:      currentUserProxy,
		apply:            winguard.Apply,
		verify:           winguard.Verify,
		remove:           winguard.Remove,
		pause:            winguard.TimedPause,
	}
}

// Read only a manually enabled proxy. Do not fetch a PAC script or attempt
// automatic discovery on behalf of the user, especially after elevation.
func currentUserProxy() string {
	const key = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	if enabled, _, err := k.GetIntegerValue("ProxyEnable"); err != nil || enabled != 1 {
		return ""
	}
	server, _, _ := k.GetStringValue("ProxyServer")
	return server
}

// LocalProxy returns only a manually configured loopback proxy, matching
// the desktop connection check. Never run automatic proxy discovery.
func LocalProxy() *url.URL { return localProxy(currentUserProxy()) }

func configPath() (string, error) {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "Clatch", "windows.json"), nil
}

func (*Host) IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func (h *Host) RestartElevated() error {
	exe, err := h.executable()
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	// Never forward arguments across UAC. The elevated window must display
	// its own settings and ask for confirmation before taking any action.
	err = windows.ShellExecute(0, verb, path, nil, nil, windows.SW_SHOWNORMAL)
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return fmt.Errorf("%w: %w", client.ErrCancelled, err)
	}
	return err
}
