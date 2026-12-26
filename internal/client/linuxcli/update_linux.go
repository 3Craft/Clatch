package linuxcli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/desktopupdate"
	"golang.org/x/sys/unix"
)

const (
	updateNetworkExit = 13
	updateInvalidExit = 14
	updateTrialExit   = 15
	updateRecordExit  = 16
)

// UpdateDesktop authorizes only the selected release. Deliver the package
// through stdin so root never opens a caller-supplied path. Do not kill the
// helper on a GUI timeout midway through swapping files.
func UpdateDesktop(tag string, data []byte) error {
	if !(desktopupdate.Release{Tag: tag}).NewerThan(desktopupdate.Version) ||
		trusted(pkexecPath, true) != nil || trusted(helperPath, true) != nil {
		return desktopupdate.ErrLocation
	}
	cmd := exec.Command(pkexecPath, "--disable-internal-agent", helperPath, "desktop-update", tag)
	cmd.Stdin = bytes.NewReader(data)
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case 126:
				return client.ErrCancelled
			case 127:
				return client.ErrVerifyPermission
			case updateNetworkExit:
				return desktopupdate.ErrHelperNetwork
			case updateRecordExit:
				return desktopupdate.ErrRecord
			case updateInvalidExit:
				return desktopupdate.ErrIntegrity
			case updateTrialExit:
				return desktopupdate.ErrTrial
			}
		}
		return desktopupdate.ErrInstall
	}
	return nil
}

func runDesktopUpdate(ctx context.Context, args []string, in io.Reader) int {
	if len(args) != 2 || !(desktopupdate.Release{Tag: args[1]}).NewerThan(desktopupdate.Version) || trusted(helperPath, true) != nil {
		return updateInvalidExit
	}
	// A user process can invoke pkexec without our GUI. Authenticate the
	// selected version, CPU, digest and size independently as root.
	r, err := (desktopupdate.Source{}).Check(ctx)
	if err != nil {
		return updateNetworkExit
	}
	if r.Tag != args[1] {
		return updateInvalidExit
	}
	data, err := r.ReadVerified(in)
	if err != nil {
		return updateInvalidExit
	}
	files, err := unpackDesktop(data, r.Tag)
	if err != nil {
		return updateInvalidExit
	}
	err = deploy.WithInstallLock(func() error {
		// Another user may already have completed an update.
		running, err := os.Stat("/proc/self/exe")
		installed, statErr := os.Stat(helperPath)
		if err != nil || statErr != nil || !os.SameFile(running, installed) {
			return desktopupdate.ErrLocation
		}
		record, err := currentInstallRecord()
		if err != nil {
			return desktopupdate.ErrRecord
		}
		if record.pending() {
			return desktopupdate.ErrTrial
		}
		for _, f := range files {
			if err := trusted(f.path, f.mode == 0755); err != nil {
				return err
			}
			if info, err := os.Lstat(f.path); err != nil || !info.Mode().IsRegular() {
				return desktopupdate.ErrLocation
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return replaceDesktop(files, exchange)
	})
	if errors.Is(err, desktopupdate.ErrRecord) {
		return updateRecordExit
	}
	if errors.Is(err, desktopupdate.ErrTrial) {
		return updateTrialExit
	}
	if err != nil {
		return 1
	}
	return 0
}

func exchange(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}

// All files are staged on their destination filesystem before committing.
// Each exchange leaves the old inode at the temporary name for rollback.
func replaceDesktop(files []desktopFile, swap func(string, string) error) error {
	staged := make([]string, len(files))
	defer func() {
		for _, path := range staged {
			if path != "" {
				os.Remove(path)
			}
		}
	}()
	for i, f := range files {
		tmp, err := os.CreateTemp(filepath.Dir(f.path), ".clatch-update-*")
		if err != nil {
			return err
		}
		staged[i] = tmp.Name()
		if _, err = tmp.Write(f.data); err == nil {
			err = tmp.Chmod(f.mode)
		}
		if err == nil {
			err = tmp.Sync()
		}
		if err = errors.Join(err, tmp.Close()); err != nil {
			return err
		}
	}
	for i, f := range files {
		if err := swap(staged[i], f.path); err != nil {
			for j := i - 1; j >= 0; j-- {
				if restoreErr := swap(staged[j], files[j].path); restoreErr != nil {
					staged[j] = "" // preserve the previous file if recovery failed
					err = errors.Join(err, restoreErr)
				}
			}
			return err
		}
	}
	return nil
}
