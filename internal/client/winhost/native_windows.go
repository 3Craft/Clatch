//go:build windows && (amd64 || arm64)

package winhost

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/winguard"
	"golang.org/x/sys/windows"
)

var _ client.Windows = (*Host)(nil)

func New() *Host {
	return &Host{
		configPath: configPath,
		executable: os.Executable,
		apply:      winguard.Apply,
		verify:     winguard.Verify,
		remove:     winguard.Remove,
		pause:      winguard.TimedPause,
	}
}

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
