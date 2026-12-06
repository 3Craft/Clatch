//go:build linux

package diagnostic

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func Run(kind, configPath string, args []string) (int, error) {
	if os.Geteuid() != 0 {
		return 1, fmt.Errorf("root is required for the restricted diagnostic account: %w", os.ErrPermission)
	}
	config, err := policy.ReadConfig(configPath)
	if err != nil {
		return 1, err
	}
	account, err := user.Lookup("clatch-trace")
	if err != nil {
		return 1, err
	}
	if account.Uid != strconv.FormatUint(uint64(config.DiagnosticUID), 10) {
		return 1, fmt.Errorf("diagnostic account does not match the approved UID")
	}
	program, families, err := diagnosticArgs(kind, config.Interface, args)
	if err != nil {
		return 2, err
	}
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return 1, err
	}
	unit := fmt.Sprintf("clatch-%s-%d-%x.service", kind, os.Getpid(), suffix)
	cmdArgs := []string{
		"--unit=" + unit, "--quiet", "--wait", "--pipe", "--collect", "--service-type=exec",
		"-p", "User=clatch-trace", "-p", "Group=clatch-trace",
		"-p", "CapabilityBoundingSet=CAP_NET_RAW", "-p", "AmbientCapabilities=CAP_NET_RAW",
		"-p", "NoNewPrivileges=yes", "-p", "RestrictAddressFamilies=" + families,
		"-p", "ProtectSystem=strict", "-p", "ProtectHome=yes", "-p", "PrivateDevices=yes",
		"-p", "KillSignal=SIGINT", "-p", "TimeoutStopSec=5s",
	}
	command := exec.Command("/usr/bin/systemd-run", append(cmdArgs, program...)...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(interrupted)
	if err := command.Start(); err != nil {
		return 1, err
	}
	defer stop(unit)
	result := make(chan error, 1)
	go func() { result <- command.Wait() }()
	select {
	case err := <-result:
		var exited *exec.ExitError
		if errors.As(err, &exited) {
			status := exited.Sys().(syscall.WaitStatus)
			if status.Signaled() {
				return 128 + int(status.Signal()), nil
			}
			return exited.ExitCode(), nil
		}
		return 0, err
	case received := <-interrupted:
		stop(unit)
		_ = command.Process.Kill()
		<-result
		return 128 + int(received.(syscall.Signal)), nil
	}
}

func stop(unit string) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, _ = system.CommandContext(ctx, "", "/usr/bin/systemctl", "stop", unit)
}
