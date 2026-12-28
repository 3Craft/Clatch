package engine

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

type stubDriver struct {
	mode        policy.Mode
	guardMode   string
	reloads     int
	watches     int
	pauses      int
	resumes     int
	resumeNonce string
}

func (d *stubDriver) Mode() policy.Mode                                              { return d.mode }
func (d *stubDriver) GuardMode() string                                              { return d.guardMode }
func (d *stubDriver) WatchServiceStatus(context.Context, policy.LoadedConfig) string { return "loaded" }
func (d *stubDriver) Verify(_ context.Context, cfg policy.LoadedConfig) (VerifyReport, error) {
	return VerifyReport{OK: true, Passed: true, Mode: string(d.mode), GuardMode: d.guardMode, Config: cfg.Path}, nil
}
func (d *stubDriver) Status(_ context.Context, cfg policy.LoadedConfig) (StatusReport, error) {
	return StatusReport{State: "healthy", Healthy: true, Mode: string(d.mode), GuardMode: d.guardMode, Config: cfg.Path}, nil
}
func (d *stubDriver) Stats(_ context.Context, cfg policy.LoadedConfig) (StatsReport, error) {
	return StatsReport{Mode: string(d.mode), GuardMode: d.guardMode, Config: cfg.Path, AllowTotal: 10, DenyTotal: 2}, nil
}
func (d *stubDriver) ExplainLive(_ context.Context, cfg policy.LoadedConfig, addr netip.Addr) (policy.Verdict, error) {
	entries, opts, err := cfg.ExplainData()
	if err != nil {
		return policy.Verdict{}, err
	}
	return policy.ExplainFor(addr, entries, opts), nil
}
func (d *stubDriver) Reload(_ context.Context, cfg policy.LoadedConfig) (policy.ReloadResult, error) {
	d.reloads++
	return policy.ReloadResult{Config: cfg.Path, Policy: cfg.PolicyPath(), DirectNetworks: 1}, nil
}
func (d *stubDriver) Uninstall(_ context.Context, _ *policy.LoadedConfig, opts UninstallOptions) (UninstallReport, error) {
	return UninstallReport{Mode: string(d.mode), GuardMode: d.guardMode, Config: opts.ConfigPath, Applied: opts.Apply, Actions: []string{"clean"}}, nil
}
func (d *stubDriver) ReconcileOnce(_ context.Context, _ policy.LoadedConfig, _ WatchOptions, _ bool) WatchEvent {
	d.watches++
	return WatchEvent{Timestamp: "2026-01-01T00:00:00Z", Action: "steady", DirectNetworks: 1, Detail: "ok"}
}
func (d *stubDriver) Pause(_ context.Context, cfg policy.LoadedConfig, opts PauseOptions) (PauseReport, error) {
	d.pauses++
	now := time.Now().UTC()
	locs := pause.LocationsForConfig(cfg)
	st := pause.State{
		Mode:       string(d.mode),
		ConfigPath: cfg.Path,
		PausedAt:   now.Format(time.RFC3339),
		Persist:    opts.Persist,
		Reason:     opts.Reason,
	}
	if !opts.UntilResume && opts.Duration > 0 {
		st.ExpiresAt = now.Add(opts.Duration).Format(time.RFC3339)
	}
	if _, err := pause.Write(locs, st); err != nil {
		return PauseReport{}, err
	}
	return PauseReport{
		Mode: string(d.mode), GuardMode: d.guardMode, Config: cfg.Path,
		Paused: true, PausedAt: st.PausedAt, ExpiresAt: st.ExpiresAt,
		Persist: opts.Persist, Reason: opts.Reason,
	}, nil
}
func (d *stubDriver) Resume(_ context.Context, cfg policy.LoadedConfig, opts ResumeOptions) (ResumeReport, error) {
	d.resumes++
	d.resumeNonce = opts.ExpectedNonce
	_ = pause.Clear(pause.LocationsForConfig(cfg))
	return ResumeReport{
		Mode: string(d.mode), GuardMode: d.guardMode, Config: cfg.Path,
		Resumed: true, WasPaused: true,
	}, nil
}

func TestEngineUnifiedWorkflows(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	cfgPath := filepath.Join(dir, "macos.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`{"schema":1,"platform":"macos","policy":`+strconv.Quote(polPath)+`}`), 0600); err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry()
	macDrv := &stubDriver{mode: policy.ModeMacOS, guardMode: "pf-single-layer"}
	reg.Register(macDrv)
	eng := New(reg)
	ctx := context.Background()

	st, err := eng.Status(ctx, cfgPath, true)
	if err != nil || !st.Healthy || st.Mode != "macos" || st.Details["watch_service"] != "loaded" {
		t.Fatalf("Status: %+v err=%v", st, err)
	}
	vr, err := eng.Verify(ctx, cfgPath, true)
	if err != nil || !vr.Passed {
		t.Fatalf("Verify: %+v err=%v", vr, err)
	}
	sr, err := eng.Stats(ctx, cfgPath, true)
	if err != nil || sr.AllowTotal != 10 || sr.DenyTotal != 2 {
		t.Fatalf("Stats: %+v err=%v", sr, err)
	}
	if _, err := eng.Reload(ctx, cfgPath, true); err != nil || macDrv.reloads != 1 {
		t.Fatalf("Reload: err=%v reloads=%d", err, macDrv.reloads)
	}
	exp, err := eng.Explain(ctx, cfgPath, true, "198.51.100.9", true)
	if err != nil || !exp.Verdict.AllowedDirect || exp.LiveMatch == nil || !*exp.LiveMatch {
		t.Fatalf("Explain: %+v err=%v", exp, err)
	}
	var watchBuf bytes.Buffer
	if err := eng.Watch(ctx, WatchOptions{ConfigPath: cfgPath, Once: true, JSON: true}, true, &watchBuf); err != nil || macDrv.watches != 1 {
		t.Fatalf("Watch: err=%v watches=%d out=%q", err, macDrv.watches, watchBuf.String())
	}

	// Unsupported topology returns ErrUnsupportedPlatform.
	routedPath := filepath.Join(dir, "routed.json")
	if err := os.WriteFile(routedPath, []byte(`{"schema":1,"lan_devices":["br-lan"],"lan":["192.168.1.0/24"],"uplinks":[{"network":"wan","device":"eth1"}],"policy":`+strconv.Quote(polPath)+`}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = eng.Verify(ctx, routedPath, true)
	var up ErrUnsupportedPlatform
	if !errors.As(err, &up) || up.Required != "Linux" {
		t.Fatalf("expected ErrUnsupportedPlatform(Linux), got %v", err)
	}
}

func watchConfig(t *testing.T) string {
	t.Helper()
	t.Cleanup(pause.SetRuntimeDirForTest(t.TempDir()))
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	cfgPath := filepath.Join(dir, "macos.json")
	stateDir := filepath.Join(dir, "state")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`{"schema":1,"platform":"macos","policy":`+strconv.Quote(polPath)+`,"state_dir":`+strconv.Quote(stateDir)+`}`), 0600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func TestEnginePauseResumeAndWatchIntegration(t *testing.T) {
	cfgPath := watchConfig(t)
	reg := NewRegistry()
	macDrv := &stubDriver{mode: policy.ModeMacOS, guardMode: "pf-single-layer"}
	reg.Register(macDrv)
	eng := New(reg)
	ctx := context.Background()

	// Pause with default duration (15m).
	pr, err := eng.Pause(ctx, PauseOptions{ConfigPath: cfgPath, Reason: "maintenance"}, true)
	if err != nil || !pr.Paused || pr.ExpiresAt == "" || pr.ResumeCommand == "" {
		t.Fatalf("Pause = %+v err=%v", pr, err)
	}

	// Status reports paused and unhealthy; Verify and Reload return ErrPaused.
	st, err := eng.Status(ctx, cfgPath, true)
	if err != nil || st.State != "paused" || st.Healthy || st.Details["watch_service"] != "loaded" {
		t.Fatalf("Status while paused = %+v err=%v", st, err)
	}
	if !strings.Contains(strings.Join(st.Warnings, "\n"), "No auto-resume timer was recorded") {
		t.Fatalf("Status while paused must report the missing timer: %+v", st)
	}
	if vr, err := eng.Verify(ctx, cfgPath, true); !errors.Is(err, pause.ErrPaused) || vr.Passed {
		t.Fatalf("Verify while paused = %+v err=%v", vr, err)
	}
	if _, err := eng.Reload(ctx, cfgPath, true); !errors.Is(err, pause.ErrPaused) {
		t.Fatalf("Reload while paused expected ErrPaused, got %v", err)
	}

	// Watch respects active pause and does NOT call ReconcileOnce.
	var watchBuf bytes.Buffer
	if err := eng.Watch(ctx, WatchOptions{ConfigPath: cfgPath, Once: true, JSON: true}, true, &watchBuf); err != nil {
		t.Fatalf("Watch while paused: %v", err)
	}
	if macDrv.watches != 0 || !strings.Contains(watchBuf.String(), `"action":"paused"`) {
		t.Fatalf("expected watch to skip reconcile while paused, watches=%d out=%q", macDrv.watches, watchBuf.String())
	}

	// Simulate expired pause lease -> Watch automatically calls Resume.
	loaded, err := policy.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	locs := pause.LocationsForConfig(loaded)
	expiredAt := time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339)
	if _, err := pause.Write(locs, pause.State{
		Mode: string(policy.ModeMacOS), ConfigPath: cfgPath,
		PausedAt: expiredAt, ExpiresAt: expiredAt, Nonce: "expired-lease",
	}); err != nil {
		t.Fatal(err)
	}
	st, err = eng.Status(ctx, cfgPath, true)
	if err != nil || st.State != "degraded" || st.Healthy {
		t.Fatalf("Status with expired pause = %+v err=%v", st, err)
	}
	details, _ := st.Details["pause"].(map[string]any)
	if details["expires_at"] != expiredAt {
		t.Fatalf("Status must expose the expired lease: %+v", st)
	}
	watchBuf.Reset()
	if err := eng.Watch(ctx, WatchOptions{ConfigPath: cfgPath, Once: true, JSON: true}, true, &watchBuf); err != nil {
		t.Fatalf("Watch on expired pause: %v", err)
	}
	if macDrv.resumes != 1 || macDrv.resumeNonce != "expired-lease" || !strings.Contains(watchBuf.String(), `"action":"resumed"`) {
		t.Fatalf("expected watch to auto-resume expired pause, resumes=%d out=%q", macDrv.resumes, watchBuf.String())
	}

	// After resume, Status returns healthy again.
	st, err = eng.Status(ctx, cfgPath, true)
	if err != nil || st.State != "healthy" || !st.Healthy {
		t.Fatalf("Status after resume = %+v err=%v", st, err)
	}
}
