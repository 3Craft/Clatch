package maccli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/system"
)

// New uses the local reader for queries. Neither the executable path nor
// the process launcher is configurable by callers or by desktop preferences.
func New() *Host {
	h := &Host{run: system.CommandStdoutContext, query: queryReader, lookup: setupLookup, flClashTUN: detectFlClashTUN}
	// Use the sudo route only for administrators with Apple's PAM module.
	// Recheck biometric availability at the time of each request.
	const adminGID = 80
	if groups, err := os.Getgroups(); err == nil && os.Geteuid() != 0 && slices.Contains(groups, adminGID) {
		sudo, _ := os.ReadFile("/etc/pam.d/sudo")
		local, _ := os.ReadFile("/etc/pam.d/sudo_local")
		if hasTouchID(string(sudo), string(local)) {
			h.touchID = runTouchID
		}
	}
	return h
}

// Recognize both Apple's sudo_local template and the older inline form.
// This selects a prompt. The system authorizes the request.
func hasTouchID(sudo, local string) bool {
	for line := range strings.SplitSeq(sudo, "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "auth" {
			continue
		}
		if fields[1] == "sufficient" && fields[2] == "pam_tid.so" {
			return true
		}
		if fields[1] == "include" && fields[2] == "sudo_local" && local != "" && hasTouchID(local, "") {
			return true
		}
	}
	return false
}

// -k ignores cached credentials and does not extend them. -S with nil stdin
// leaves the system PAM dialog as the only interactive input. Never send a
// password or shell program through sudo's password input.
func touchIDCommand(ctx context.Context, script string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/sudo", "-k", "-S", "-p", "", "-u", "root", "--",
		"/bin/sh", "-c", "echo clatch.authorized\n"+script)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

func runTouchID(ctx context.Context, script string) ([]byte, error) {
	out, err := touchIDCommand(ctx, script).Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return touchIDResult(out, err)
}

// sudo and the CLI can both exit with status 1. The shell announces itself
// before preflight so a CLI failure is never presented as a cancelled prompt.
func touchIDResult(out []byte, err error) ([]byte, error) {
	data, started := bytes.CutPrefix(out, []byte("clatch.authorized\n"))
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if !started && exit.ExitCode() == 1 {
			return nil, client.ErrTouchID
		}
		if msg := strings.TrimSpace(string(exit.Stderr)); started && msg != "" {
			return nil, fmt.Errorf("clatch: %w: %s", err, msg)
		}
	}
	if err != nil {
		return nil, err
	}
	if !started {
		return nil, errors.New("missing Clatch authorization marker")
	}
	return data, nil
}
