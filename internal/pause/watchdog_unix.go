//go:build unix

package pause

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"clatch-gateway/internal/system"
)

// StartWatchdog spawns a detached background process that automatically runs
// `clatch pause _watchdog` after duration elapses to restore the guard.
func StartWatchdog(cfgPath, nonce string, duration time.Duration) (int, error) {
	if duration <= 0 {
		return 0, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	secs := int64(duration.Seconds())
	if secs < 1 {
		secs = 1
	}
	cmd := exec.Command(exe, "pause", "_watchdog",
		"--config", cfgPath,
		"--nonce", nonce,
		"--wait", strconv.FormatInt(secs, 10))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

// CancelWatchdog terminates an active pause watchdog process after verifying its command line
// so recycled PIDs are never signaled.
func CancelWatchdog(pid int) {
	if pid <= 1 {
		return
	}
	cmdLine, ok := processCommandLine(pid)
	if !ok {
		return
	}
	if !strings.Contains(cmdLine, "pause") || !strings.Contains(cmdLine, "_watchdog") {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
}

func processCommandLine(pid int) (string, bool) {
	if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil && len(raw) > 0 {
		return strings.ReplaceAll(string(raw), "\x00", " "), true
	}
	out, err := system.CommandStdout("", "/bin/ps", "-p", strconv.Itoa(pid), "-o", "command=")
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}
