//go:build darwin

package macos

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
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
	anchor := policy.DefaultMacOSAnchor
	stateDir := policy.DefaultMacOSStateDir
	if cfg, err := policy.ReadMacOSConfig(cfgPath); err == nil {
		anchor = cfg.Anchor
		stateDir = cfg.StateDir
	}
	return runWatchdogLocked(anchor, stateDir, nonce, func() error {
		if err := requireRoot("roll back macOS PF rules"); err != nil {
			return err
		}
		_, err := installRollbackLocked(anchor, stateDir)
		return err
	})
}

func runWatchdogLocked(anchor, stateDir, nonce string, rollbackFn func() error) error {
	return WithLock(stateDir, func() error {
		pending, ok := readPendingInstall(stateDir)
		if !ok || pending.Nonce != nonce {
			return nil
		}
		return rollbackFn()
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
	if pending, ok := readPendingInstall(stateDir); ok && pending.WatchdogPID > 0 {
		terminateWatchdogPID(pending.WatchdogPID)
	}
}

func terminateWatchdogPID(pid int) {
	if pid <= 1 {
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
