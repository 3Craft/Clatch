package macos

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

// The watchdog and manual rollback share cleanup. Exercise the real PID
// check in an isolated child so a regression cannot terminate the test runner.
func TestTimedRollbackDoesNotTerminateItself(t *testing.T) {
	if os.Getenv("CLATCH_TEST_WATCHDOG_CHILD") == "1" {
		dir := t.TempDir()
		p := PendingInstall{ConfigPath: policy.DefaultConfigPath, Anchor: identity.Guard, Nonce: "test", WatchdogPID: os.Getpid()}
		if err := system.WriteJSONAtomic(filepath.Join(dir, pendingFileName), p, 0600); err != nil {
			t.Fatal(err)
		}
		ran := false
		err := runWatchdogLocked(p.ConfigPath, dir, p.Nonce, func(string) error {
			cancelExistingWatchdog(dir)
			time.Sleep(50 * time.Millisecond)
			ran = true
			return nil
		})
		if err != nil || !ran {
			t.Fatal(ran, err)
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTimedRollbackDoesNotTerminateItself$", "--", "install", "_watchdog")
	cmd.Env = append(os.Environ(), "CLATCH_TEST_WATCHDOG_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("watchdog stopped before cleanup: %v: %s", err, out)
	}
}
