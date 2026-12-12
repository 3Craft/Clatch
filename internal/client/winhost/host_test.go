package winhost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/winguard"
)

func requireGuardTimeout(t *testing.T, ctx context.Context) {
	t.Helper()
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > guardTimeout || ctx.Err() != nil {
		t.Fatalf("missing or invalid guard deadline: %v, %v", deadline, ctx.Err())
	}
}

func TestApplyValidatesThenSavesBeforeWFP(t *testing.T) {
	saved := filepath.Join(t.TempDir(), "Clatch", "windows.json")
	h := &Host{configPath: func() (string, error) { return saved, nil }}
	// No WFP function is wired yet. Any attempt to apply would fail the test.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.ApplyEntries(ctx, client.WindowsDraft{Text: "192.0.2.7"}); !errors.Is(err, context.Canceled) || errors.Is(err, client.ErrSaved) {
		t.Fatalf("cancelled before save: %v", err)
	}
	if _, err := h.ApplyEntries(t.Context(), client.WindowsDraft{Text: "invalid"}); err == nil || errors.Is(err, client.ErrSaved) {
		t.Fatalf("invalid draft: %v", err)
	}
	if _, err := os.Stat(saved); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected settings before valid apply: %v", err)
	}
	wfpError := errors.New("WFP transaction aborted")
	h.apply = func(ctx context.Context, cfg winguard.Config) (winguard.Report, error) {
		requireGuardTimeout(t, ctx)
		got, err := winguard.ReadConfig(saved)
		if err != nil || !slices.Equal(got.DirectCIDRs, cfg.DirectCIDRs) || !slices.Equal(got.DirectCIDRs, []string{"192.0.2.7/32"}) {
			t.Fatalf("disk %v, apply %v, err %v", got, cfg, err)
		}
		return winguard.Report{Action: "apply", Active: wfpError == nil}, wfpError
	}
	report, err := h.ApplyEntries(t.Context(), client.WindowsDraft{Text: "192.0.2.7"})
	if !errors.Is(err, client.ErrSaved) || !errors.Is(err, wfpError) || report.Active {
		t.Fatalf("failed WFP apply: %+v, %v", report, err)
	}
	if cfg, err := winguard.ReadConfig(saved); err != nil || !slices.Equal(cfg.DirectCIDRs, []string{"192.0.2.7/32"}) {
		t.Fatalf("failed apply lost saved draft: %v, %v", cfg, err)
	}
	wfpError = nil
	if report, err := h.ApplyEntries(t.Context(), client.WindowsDraft{Text: "192.0.2.7"}); err != nil || !report.Active {
		t.Fatalf("retry after failed apply: %+v, %v", report, err)
	}
}

func TestLoadReportsPathResolutionErrors(t *testing.T) {
	h := &Host{
		configPath: func() (string, error) { return "", os.ErrPermission },
		executable: func() (string, error) { return "", os.ErrNotExist },
	}
	if _, path, err := h.LoadEntries(); !errors.Is(err, os.ErrPermission) || path != "" {
		t.Fatalf("settings path: %q, %v", path, err)
	}
	saved := filepath.Join(t.TempDir(), "windows.json")
	h.configPath = func() (string, error) { return saved, nil }
	if _, path, err := h.LoadEntries(); !errors.Is(err, os.ErrNotExist) || path != settingsLabel {
		t.Fatalf("executable path: %q, %v", path, err)
	}
}

func TestSaveFailureBlocksApplyButNotRecovery(t *testing.T) {
	h := &Host{
		configPath: func() (string, error) { return "", os.ErrPermission },
		remove: func(ctx context.Context) (winguard.Report, error) {
			requireGuardTimeout(t, ctx)
			return winguard.Report{Action: "remove"}, nil
		},
	}
	if _, err := h.ApplyEntries(t.Context(), client.WindowsDraft{Text: "192.0.2.7"}); !errors.Is(err, os.ErrPermission) || errors.Is(err, client.ErrSaved) {
		t.Fatalf("config error: %v", err)
	}
	if got, err := h.RemoveGuard(t.Context()); err != nil || got.Action != "remove" {
		t.Fatalf("remove must not need a readable draft: %+v, %v", got, err)
	}
}

func TestVerifyDistinguishesOffFromUnverified(t *testing.T) {
	for _, cause := range []error{nil, fmt.Errorf("WFP: %w", winguard.ErrNotInstalled), os.ErrPermission, errors.New("rule mismatch")} {
		h := &Host{verify: func(ctx context.Context, cfg winguard.Config) (winguard.Report, error) {
			requireGuardTimeout(t, ctx)
			if !slices.Equal(cfg.DirectCIDRs, []string{"192.0.2.8/32"}) {
				t.Fatalf("guard received %v", cfg)
			}
			return winguard.Report{Action: "verify", Active: cause == nil}, cause
		}}
		got, err := h.VerifyEntries(t.Context(), client.WindowsDraft{Text: "192.0.2.8"})
		want := cause
		if errors.Is(cause, winguard.ErrNotInstalled) {
			want = nil
		}
		if !errors.Is(err, want) || got.Active != (cause == nil) {
			t.Fatalf("verify with %v: %+v, %v", cause, got, err)
		}
		if errors.Is(err, client.ErrVerifyPermission) != errors.Is(cause, os.ErrPermission) {
			t.Fatalf("incorrect permission feedback for %v: %v", cause, err)
		}
	}
}

func TestTimedPauseOwnsSessionUntilCloseCompletes(t *testing.T) {
	ctx, resume := context.WithCancel(t.Context())
	defer resume()
	deadline := time.Now().Add(time.Hour)
	closeError := errors.New("close pending")
	var events []string
	h := &Host{pause: func(session context.Context, cfg winguard.Config, d time.Duration, started func(time.Time), closingError func(error)) error {
		if _, bounded := session.Deadline(); bounded || d != time.Hour || !slices.Equal(cfg.DirectCIDRs, []string{"192.0.2.7/32"}) {
			t.Fatalf("unexpected pause inputs: deadline=%t duration=%v cfg=%v", bounded, d, cfg)
		}
		started(deadline)
		if !errors.Is(session.Err(), context.Canceled) {
			t.Fatal("resume did not cancel the live session")
		}
		closingError(closeError)
		events = append(events, "closed")
		return nil
	}}
	err := h.TimedPause(ctx, client.WindowsDraft{Text: "192.0.2.7"}, time.Hour, func(until time.Time) {
		if !until.Equal(deadline) {
			t.Fatalf("deadline: %v", until)
		}
		events = append(events, "started")
		resume()
	}, func(err error) {
		if !errors.Is(err, closeError) {
			t.Fatalf("close: %v", err)
		}
		events = append(events, "retrying")
	})
	if err != nil || !slices.Equal(events, []string{"started", "retrying", "closed"}) {
		t.Fatalf("pause notifications: %v, %v", events, err)
	}
	if err := h.TimedPause(ctx, client.WindowsDraft{Text: "192.0.2.7"}, time.Hour, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context must not open a new session: %v", err)
	}
}
