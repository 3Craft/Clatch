package system

import (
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
