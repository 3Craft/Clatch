package engine

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"clatch-gateway/internal/policy"
)

type stubDriver struct {
	mode      policy.Mode
	guardMode string
	reloads   int
	watches   int
}

func (d *stubDriver) Mode() policy.Mode { return d.mode }
func (d *stubDriver) GuardMode() string { return d.guardMode }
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

func TestEngineUnifiedWorkflows(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	cfgPath := filepath.Join(dir, "macos.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`{"schema":1,"platform":"macos","policy":"`+polPath+`"}`), 0600); err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry()
	macDrv := &stubDriver{mode: policy.ModeMacOS, guardMode: "pf-single-layer"}
	reg.Register(macDrv)
	eng := New(reg)
	ctx := context.Background()

	st, err := eng.Status(ctx, cfgPath, true)
	if err != nil || !st.Healthy || st.Mode != "macos" {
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
	if err := os.WriteFile(routedPath, []byte(`{"schema":1,"lan_devices":["br-lan"],"lan":["192.168.1.0/24"],"uplinks":[{"network":"wan","device":"eth1"}],"policy":"`+polPath+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = eng.Verify(ctx, routedPath, true)
	var up ErrUnsupportedPlatform
	if !errors.As(err, &up) || up.Required != "Linux" {
		t.Fatalf("expected ErrUnsupportedPlatform(Linux), got %v", err)
	}
}
