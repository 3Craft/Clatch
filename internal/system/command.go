package system

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// DefaultCommandTimeout bounds external command invocations unless callers pass
// an explicit context via CommandContext.
const DefaultCommandTimeout = 30 * time.Second

// Command executes an external command with DefaultCommandTimeout and returns
// its combined stdout/stderr output.
func Command(input string, command string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultCommandTimeout)
	defer cancel()
	return CommandContext(ctx, input, command, args...)
}

// CommandStdout executes an external command with DefaultCommandTimeout and
// returns only stdout, while including stderr (or stdout) in any error message.
// Use this for tools like pfctl that emit benign warnings to stderr.
func CommandStdout(input string, command string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultCommandTimeout)
	defer cancel()
	return CommandStdoutContext(ctx, input, command, args...)
}

// CommandStdoutContext executes an external command bound to ctx and returns
// only stdout, including stderr/stdout diagnostics on error.
func CommandStdoutContext(ctx context.Context, input string, command string, args ...string) ([]byte, error) {
	process := exec.CommandContext(ctx, command, args...)
	if input != "" {
		process.Stdin = strings.NewReader(input)
	}
	var stdout, stderr bytes.Buffer
	process.Stdout = &stdout
	process.Stderr = &stderr
	if err := process.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return stdout.Bytes(), fmt.Errorf("%s %s: %w: %s", command, strings.Join(args, " "), err, msg)
		}
		return stdout.Bytes(), fmt.Errorf("%s %s: %w", command, strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

// CommandContext executes an external command bound to ctx and returns its
// combined stdout/stderr output.
func CommandContext(ctx context.Context, input string, command string, args ...string) ([]byte, error) {
	process := exec.CommandContext(ctx, command, args...)
	if input != "" {
		process.Stdin = strings.NewReader(input)
	}
	out, err := process.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		trimmed := strings.TrimSpace(string(out))
		if trimmed != "" {
			return nil, fmt.Errorf("%s %s: %w: %s", command, strings.Join(args, " "), err, trimmed)
		}
		return nil, fmt.Errorf("%s %s: %w", command, strings.Join(args, " "), err)
	}
	return out, nil
}
