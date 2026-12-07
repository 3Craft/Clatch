package pause

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"clatch-gateway/internal/policy"
)

func TestPauseLeaseLifecycle(t *testing.T) {
	rtDir := t.TempDir()
	defer SetRuntimeDirForTest(rtDir)()

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.json")
	locs := LocationsFor(policy.ModeRouted, cfgPath, "")

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Initially inactive.
	insp, err := Inspect(locs, now)
	if err != nil || insp.Active || insp.Expired {
		t.Fatalf("expected inactive initially, got %+v err=%v", insp, err)
	}

	// Ephemeral pause with 15m TTL writes to runtime dir only.
	st := State{
		Mode:       string(policy.ModeRouted),
		ConfigPath: cfgPath,
		PausedAt:   now.Format(time.RFC3339),
		ExpiresAt:  now.Add(15 * time.Minute).Format(time.RFC3339),
		Persist:    false,
		Reason:     "debug wan",
		SavedCapture: &SavedCapture{
			Kind:   "routed_tproxy",
			Config: cfgPath,
			Port:   12345,
		},
	}
	written, err := Write(locs, st)
	if err != nil || written != locs.Runtime {
		t.Fatalf("Write runtime = %q err=%v, want %q", written, err, locs.Runtime)
	}
	if _, err := os.Stat(locs.Persist); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("persist file should not exist for ephemeral pause")
	}

	// Active before expiry.
	insp, err = Inspect(locs, now.Add(5*time.Minute))
	if err != nil || !insp.Active || insp.Expired || insp.Remaining != 10*time.Minute {
		t.Fatalf("Inspect active = %+v err=%v", insp, err)
	}
	if insp.State.SavedCapture == nil || insp.State.SavedCapture.Port != 12345 {
		t.Fatalf("saved capture lost: %+v", insp.State.SavedCapture)
	}
	if !errors.Is(ActiveError(insp), ErrPaused) {
		t.Fatalf("ActiveError should wrap ErrPaused")
	}

	// Expired at/after deadline.
	insp, err = Inspect(locs, now.Add(15*time.Minute))
	if err != nil || insp.Active || !insp.Expired {
		t.Fatalf("Inspect expired = %+v err=%v", insp, err)
	}

	// Upgrading to persistent pause removes runtime file and writes persist file.
	st.Persist = true
	st.ExpiresAt = ""
	written, err = Write(locs, st)
	if err != nil || written != locs.Persist {
		t.Fatalf("Write persist = %q err=%v, want %q", written, err, locs.Persist)
	}
	if _, err := os.Stat(locs.Runtime); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runtime file should be removed when switching to persist pause")
	}

	// Until-resume never expires.
	insp, err = Inspect(locs, now.Add(48*time.Hour))
	if err != nil || !insp.Active || insp.Expired || insp.Path != locs.Persist {
		t.Fatalf("Inspect persist = %+v err=%v", insp, err)
	}

	// Clear removes both.
	if err := Clear(locs); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	insp, err = Inspect(locs, now)
	if err != nil || insp.Active || insp.Expired {
		t.Fatalf("Inspect after Clear = %+v err=%v", insp, err)
	}
}

func TestLocationsForMacOSUsesStateDirForPersist(t *testing.T) {
	rtDir := t.TempDir()
	defer SetRuntimeDirForTest(rtDir)()

	stateDir := filepath.Join(t.TempDir(), "state")
	locs := LocationsFor(policy.ModeMacOS, "/etc/clatch/config.json", stateDir)
	if locs.Runtime != filepath.Join(rtDir, fileName) {
		t.Fatalf("unexpected runtime path: %s", locs.Runtime)
	}
	if locs.Persist != filepath.Join(stateDir, fileName) {
		t.Fatalf("unexpected persist path: %s", locs.Persist)
	}
}
