//go:build windows && (amd64 || arm64)

package winhost

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/winguard"
)

// TestWindowsGuardLive commits real filters. Only run on a disposable,
// disconnected, elevated Windows guest with no existing Clatch guard.
func TestWindowsGuardLive(t *testing.T) {
	if os.Getenv("CLATCH_TEST_WINDOWS_LIVE") != "isolated-vm" {
		t.Skip("requires CLATCH_TEST_WINDOWS_LIVE=isolated-vm on an offline test VM")
	}
	h := New()
	if !h.IsElevated() {
		t.Fatal("requires administrator privileges")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range interfaces {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			t.Fatal("refusing live WFP test on a connected interface")
		}
	}

	draft := client.WindowsDraft{Text: "192.0.2.10/32"}
	const pausedExit = 86
	cfg := draftConfig(draft)
	if os.Args[len(os.Args)-1] == "pause-child" {
		// Exit without running defers. The OS must close the dynamic
		// session and leave the verified permanent policy intact.
		err := h.TimedPause(t.Context(), draft, time.Minute, func(time.Time) {
			os.Exit(pausedExit)
		}, func(err error) { t.Error(err) })
		t.Fatalf("child did not enter pause: %v", err)
	}
	if _, err := winguard.Verify(t.Context(), cfg); !errors.Is(err, winguard.ErrNotInstalled) {
		var code syscall.Errno
		if errors.As(err, &code) {
			t.Logf("WFP status: %#x", uint64(code))
		}
		t.Fatalf("refusing to change existing or unverified guard: %v", err)
	}

	path := filepath.Join(t.TempDir(), "windows.json")
	h.configPath = func() (string, error) { return path, nil }
	report, err := h.ApplyEntries(t.Context(), draft)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	t.Cleanup(func() {
		if _, err := h.RemoveGuard(context.Background()); err != nil {
			t.Errorf("cleanup: %v", err)
		}
		if _, err := winguard.Verify(context.Background(), cfg); !errors.Is(err, winguard.ErrNotInstalled) {
			t.Errorf("expected no installed sublayer after cleanup, got %v", err)
		} else {
			t.Log("removed and verified absence of the test policy")
		}
	})
	if !report.Active {
		t.Fatal("apply did not verify the guard")
	}
	check := func() {
		t.Helper()
		if report, err := h.VerifyEntries(t.Context(), draft); err != nil || !report.Active {
			t.Fatalf("expected active verified guard: %+v, %v", report, err)
		}
	}
	check()

	for _, early := range []bool{true, false} {
		ctx, resume := context.WithCancel(t.Context())
		var deadline time.Time
		err := h.TimedPause(ctx, draft, 2*time.Second, func(until time.Time) {
			deadline = until
			if r, err := winguard.Verify(t.Context(), cfg); err == nil || errors.Is(err, winguard.ErrNotInstalled) || r.Active {
				t.Errorf("unexpected guard state during pause: %+v, %v", r, err)
			}
			if early {
				resume()
			}
		}, func(err error) { t.Errorf("close session: %v", err) })
		resume()
		if err != nil || deadline.IsZero() || early != time.Now().Before(deadline) {
			t.Fatalf("pause early=%t deadline=%v err=%v", early, deadline, err)
		}
		check()
		t.Logf("verified restored persistent filters after pause (early=%t)", early)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-test.run=^TestWindowsGuardLive$", "--", "pause-child")
	if output, err := cmd.CombinedOutput(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != pausedExit {
		t.Fatalf("pause child: %v %s", err, output)
	}
	// BFE may need a moment to observe RPC client termination.
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); {
		if r, err := h.VerifyEntries(t.Context(), draft); err == nil && r.Active {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	check()
	t.Log("verified restored persistent filters after abrupt child exit")
}
