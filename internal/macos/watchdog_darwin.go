//go:build darwin

package macos

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

// RunWatchdog sleeps for trialSeconds and rolls back atomically under WithLock
// only if pending-install.json still holds the matching nonce.
func RunWatchdog(cfgPath, nonce string, trialSeconds int) error {
	if trialSeconds <= 0 {
		return nil
	}
	time.Sleep(time.Duration(trialSeconds) * time.Second)
	stateDir := policy.DefaultMacOSStateDir
	if cfg, err := policy.ReadMacOSConfig(cfgPath); err == nil {
		stateDir = cfg.StateDir
	}
	return runWatchdogLocked(cfgPath, stateDir, nonce, func(anchor string) error {
		if err := requireRoot("roll back macOS PF rules"); err != nil {
			return err
		}
		if err := stopManagedWatches(anchor, cfgPath); err != nil {
			return fmt.Errorf("stop watch before timed rollback: %w", err)
		}
		_, err := installRollbackLocked(anchor, stateDir)
		return err
	})
}

// The pending record controls a privileged PF operation. Unlike the status
// probe, never interpret a malformed or untrusted record as "no timer".
func pendingForRollback(stateDir string) (PendingInstall, bool, error) {
	var pending PendingInstall
	file, err := os.OpenFile(filepath.Join(stateDir, pendingFileName), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return pending, false, nil
	}
	if err != nil {
		return pending, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return pending, false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || !info.Mode().IsRegular() || info.Mode().Perm()&022 != 0 || info.Size() > 64<<10 {
		return pending, false, errors.New("unsafe pending PF installation record")
	}
	data, err := io.ReadAll(io.LimitReader(file, 64<<10))
	if err != nil {
		return pending, false, err
	}
	if json.Unmarshal(data, &pending) != nil || pending.Nonce == "" || pending.ConfigPath == "" || !policy.ValidMacOSAnchor(pending.Anchor) {
		return pending, false, errors.New("invalid pending PF installation record")
	}
	return pending, true, nil
}

// A timed rollback must address the anchor actually installed, even if the
// config was edited or became unreadable during the trial.
func runWatchdogLocked(cfgPath, stateDir, nonce string, rollbackFn func(string) error) error {
	return withRollbackLocks(stateDir, func() error {
		pending, ok, err := pendingForRollback(stateDir)
		if err != nil {
			return err
		}
		if !ok || nonce == "" || pending.Nonce != nonce {
			return nil
		}
		if pending.ConfigPath != cfgPath {
			return fmt.Errorf("pending installation belongs to a different configuration than %s", cfgPath)
		}
		if err := rollbackFn(pending.Anchor); err != nil {
			return err
		}
		return pending.Backup.restore(stateDir)
	})
}

func startRollbackWatchdog(cfgPath, nonce string, trialSeconds int) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(exe, "install", "_watchdog",
		"--config", cfgPath,
		"--nonce", nonce,
		"--trial", fmt.Sprintf("%d", trialSeconds))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

func cancelExistingWatchdog(stateDir string) {
	if pending, ok, err := pendingForRollback(stateDir); err == nil && ok && pending.WatchdogPID > 0 {
		terminateWatchdogPID(pending.WatchdogPID)
	}
}

func terminateWatchdogPID(pid int) {
	// A timed rollback calls the same cleanup as a manual rollback. Killing
	// its own PID here would leave the pending record and PF guard in place.
	if pid <= 1 || pid == os.Getpid() {
		return
	}
	out, err := system.CommandStdout("", "/bin/ps", "-p", strconv.Itoa(pid), "-o", "command=")
	if err != nil {
		return
	}
	cmdLine := string(out)
	if !strings.Contains(cmdLine, "install") || !strings.Contains(cmdLine, "_watchdog") {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
}

func randomNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
