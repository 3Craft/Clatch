package engine

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

// Engine orchestrates cross-platform Clatch workflows over registered OS drivers.
type Engine struct {
	registry *Registry
}

// New constructs an Engine backed by registry.
func New(registry *Registry) *Engine {
	if registry == nil {
		registry = NewRegistry()
	}
	return &Engine{registry: registry}
}

// Driver returns the registered driver for mode or ErrUnsupportedPlatform.
func (e *Engine) Driver(command string, mode policy.Mode) (Driver, error) {
	if d, ok := e.registry.DriverFor(mode); ok {
		return d, nil
	}
	return nil, ErrUnsupportedPlatform{Command: command, Required: RequiredPlatform(mode)}
}

// DefaultHostMode returns the native host topology mode for the current OS.
func DefaultHostMode() policy.Mode {
	if runtime.GOOS == "darwin" {
		return policy.ModeMacOS
	}
	return policy.ModeSingleArm
}

func (e *Engine) loadForCommand(cmd, configPath string, explicit bool) (policy.LoadedConfig, Driver, error) {
	resolved, mode, exists := policy.ResolveConfigPath(configPath, explicit)
	if !exists {
		if !explicit {
			mode = DefaultHostMode()
		}
		if _, err := e.Driver(cmd, mode); err != nil {
			return policy.LoadedConfig{}, nil, err
		}
		return policy.LoadedConfig{}, nil, fmt.Errorf("config file not found: %s: %w", resolved, os.ErrNotExist)
	}
	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		// If file is readable (not permission error) and targets an unsupported OS, report platform error first.
		if !os.IsPermission(err) {
			if _, dErr := e.Driver(cmd, mode); dErr != nil {
				return policy.LoadedConfig{}, nil, dErr
			}
		}
		return policy.LoadedConfig{}, nil, err
	}
	d, err := e.Driver(cmd, cfg.Mode)
	if err != nil {
		return policy.LoadedConfig{}, nil, err
	}
	return cfg, d, nil
}

// Status returns unified runtime status, gracefully reporting "unconfigured" when the default config is absent.
func (e *Engine) Status(ctx context.Context, configPath string, explicit bool) (StatusReport, error) {
	resolved, mode, exists := policy.ResolveConfigPath(configPath, explicit)
	if !exists {
		if !explicit {
			hostMode := DefaultHostMode()
			if d, ok := e.registry.DriverFor(hostMode); ok {
				return StatusReport{
					State:     "unconfigured",
					Healthy:   false,
					Mode:      string(hostMode),
					GuardMode: d.GuardMode(),
					Config:    resolved,
					Summary:   fmt.Sprintf("Clatch is not configured yet (%s not found).", resolved),
					NextSteps: unconfiguredNextSteps(hostMode),
				}, nil
			}
		}
		if _, err := e.Driver("status", mode); err != nil {
			return StatusReport{}, err
		}
		return StatusReport{}, fmt.Errorf("config file not found: %s: %w", resolved, os.ErrNotExist)
	}
	cfg, d, err := e.loadForCommand("status", configPath, explicit)
	if err != nil {
		return StatusReport{}, err
	}
	var rep StatusReport
	insp, pErr := pause.Inspect(pause.LocationsForConfig(cfg), time.Now())
	if pErr == nil && insp.Active {
		rep = pausedStatusReport(cfg, d, insp)
	} else {
		rep, err = d.Status(ctx, cfg)
		if err != nil {
			return rep, err
		}
	}
	if watcher, ok := d.(WatchServiceDriver); ok {
		if rep.Details == nil {
			rep.Details = make(map[string]any)
		}
		rep.Details["watch_service"] = watcher.WatchServiceStatus(ctx, cfg)
	}
	if pErr == nil && insp.Expired {
		rep.Issues = append(rep.Issues, fmt.Sprintf("pause lease expired at %s; run `%s` to restore guard", insp.State.ExpiresAt, ResumeCommandFor(cfg)))
		rep.State = "degraded"
		rep.Healthy = false
		if rep.Details == nil {
			rep.Details = make(map[string]any)
		}
		rep.Details["pause"] = pauseStatusDetails(insp)
	}
	return rep, nil
}

// ResumeCommandFor formats the operator command to resume guard enforcement for cfg.
func ResumeCommandFor(cfg policy.LoadedConfig) string {
	prefix := "clatch"
	if cfg.Mode == policy.ModeMacOS {
		prefix = "sudo clatch"
	}
	if cfg.Path != "" && cfg.Path != policy.DefaultConfigPath {
		return fmt.Sprintf("%s resume --config %s", prefix, cfg.Path)
	}
	return prefix + " resume"
}

func pausedStatusReport(cfg policy.LoadedConfig, d Driver, insp pause.Inspection) StatusReport {
	resumeCmd := ResumeCommandFor(cfg)
	summary := fmt.Sprintf("Guard is paused until manual resume (%s / %s)", cfg.Mode, d.GuardMode())
	if insp.State.ExpiresAt != "" {
		summary = fmt.Sprintf("Guard is paused (remaining %s, until %s)", pause.FormatRemaining(insp.Remaining), insp.State.ExpiresAt)
	}
	if insp.State.Reason != "" {
		summary += " — " + insp.State.Reason
	}
	warnings := []string{"Fail-closed egress protection is temporarily suspended while paused."}
	if insp.State.Persist {
		warnings = append(warnings, "Persistent pause is enabled (--persist); protection will stay paused across reboots until resumed or expired.")
	}
	if insp.State.ExpiresAt != "" && insp.State.WatchdogPID == 0 {
		warnings = append(warnings, "No auto-resume timer was recorded; resume manually if protection remains paused.")
	}
	return StatusReport{
		State:     "paused",
		Healthy:   false,
		Mode:      string(cfg.Mode),
		GuardMode: d.GuardMode(),
		Config:    cfg.Path,
		Summary:   summary,
		Warnings:  warnings,
		NextSteps: []string{resumeCmd},
		Details:   map[string]any{"pause": pauseStatusDetails(insp)},
	}
}

func pauseStatusDetails(insp pause.Inspection) map[string]any {
	return map[string]any{
		"paused_at":       insp.State.PausedAt,
		"expires_at":      insp.State.ExpiresAt,
		"remaining":       pause.FormatRemaining(insp.Remaining),
		"persist":         insp.State.Persist,
		"reason":          insp.State.Reason,
		"stop_capture":    insp.State.StopCapture,
		"saved_capture":   insp.State.SavedCapture,
		"watchdog_pid":    insp.State.WatchdogPID,
		"pause_file_path": insp.Path,
	}
}

func unconfiguredNextSteps(mode policy.Mode) []string {
	if mode == policy.ModeMacOS {
		return []string{
			"sudo clatch init policy --output /etc/clatch/policy.json",
			"sudo clatch init macos --policy /etc/clatch/policy.json --output /etc/clatch/config.json",
			"clatch doctor",
		}
	}
	return []string{
		"clatch init profile --backend xray-core --output /root/gateway-profile.json",
		"clatch init policy --output /root/gateway-policy.json",
		"clatch doctor --profile /root/gateway-profile.json",
	}
}

func (e *Engine) Verify(ctx context.Context, configPath string, explicit bool) (VerifyReport, error) {
	cfg, d, err := e.loadForCommand("guard verify", configPath, explicit)
	if err != nil {
		return VerifyReport{}, err
	}
	if insp, pErr := pause.Inspect(pause.LocationsForConfig(cfg), time.Now()); pErr == nil && insp.Active {
		pErr := pause.ActiveError(insp)
		return VerifyReport{
			OK:        false,
			Passed:    false,
			Mode:      string(cfg.Mode),
			GuardMode: d.GuardMode(),
			Config:    cfg.Path,
			Summary:   pErr.Error(),
			Issues:    []string{fmt.Sprintf("%s; run `%s` to re-enable", pErr.Error(), ResumeCommandFor(cfg))},
			Details: map[string]any{
				"paused":     true,
				"paused_at":  insp.State.PausedAt,
				"expires_at": insp.State.ExpiresAt,
				"persist":    insp.State.Persist,
				"reason":     insp.State.Reason,
			},
		}, pErr
	}
	return d.Verify(ctx, cfg)
}

func (e *Engine) Stats(ctx context.Context, configPath string, explicit bool) (StatsReport, error) {
	cfg, d, err := e.loadForCommand("stats", configPath, explicit)
	if err != nil {
		return StatsReport{}, err
	}
	return d.Stats(ctx, cfg)
}

func (e *Engine) Reload(ctx context.Context, configPath string, explicit bool) (policy.ReloadResult, error) {
	cfg, d, err := e.loadForCommand("reload", configPath, explicit)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	if insp, pErr := pause.Inspect(pause.LocationsForConfig(cfg), time.Now()); pErr == nil && insp.Active {
		return policy.ReloadResult{}, fmt.Errorf("%w; run `%s` before reloading", pause.ActiveError(insp), ResumeCommandFor(cfg))
	}
	rd, ok := d.(ReloadDriver)
	if !ok {
		return policy.ReloadResult{}, fmt.Errorf("reload is not supported for %s mode", cfg.Mode)
	}
	return rd.Reload(ctx, cfg)
}

// Pause temporarily suspends guard enforcement across Linux, OpenWrt, or macOS.
func (e *Engine) Pause(ctx context.Context, opts PauseOptions, explicit bool) (PauseReport, error) {
	cfg, d, err := e.loadForCommand("pause", opts.ConfigPath, explicit)
	if err != nil {
		return PauseReport{}, err
	}
	pd, ok := d.(PauseDriver)
	if !ok {
		return PauseReport{}, fmt.Errorf("pause is not supported for %s mode", cfg.Mode)
	}
	if !opts.UntilResume && opts.Duration <= 0 {
		opts.Duration = pause.DefaultDuration
	}
	opts.ConfigPath = cfg.Path
	rep, err := pd.Pause(ctx, cfg, opts)
	if err == nil && rep.ResumeCommand == "" {
		rep.ResumeCommand = ResumeCommandFor(cfg)
	}
	return rep, err
}

// Resume restores guard enforcement after a pause (or verifies/re-arms guard idempotently).
func (e *Engine) Resume(ctx context.Context, opts ResumeOptions, explicit bool) (ResumeReport, error) {
	cfg, d, err := e.loadForCommand("resume", opts.ConfigPath, explicit)
	if err != nil {
		return ResumeReport{}, err
	}
	pd, ok := d.(PauseDriver)
	if !ok {
		return ResumeReport{}, fmt.Errorf("resume is not supported for %s mode", cfg.Mode)
	}
	opts.ConfigPath = cfg.Path
	return pd.Resume(ctx, cfg, opts)
}

func (e *Engine) Uninstall(ctx context.Context, opts UninstallOptions, explicit bool) (UninstallReport, error) {
	resolved, mode, exists := policy.ResolveConfigPath(opts.ConfigPath, explicit)
	var loaded *policy.LoadedConfig
	if exists {
		cfg, err := policy.LoadConfig(resolved)
		if err == nil {
			loaded = &cfg
			mode = cfg.Mode
		} else if os.IsPermission(err) {
			return UninstallReport{}, err
		}
	} else if !explicit {
		mode = DefaultHostMode()
	}
	d, err := e.Driver("uninstall", mode)
	if err != nil {
		return UninstallReport{}, err
	}
	ud, ok := d.(UninstallDriver)
	if !ok {
		return UninstallReport{}, fmt.Errorf("uninstall is not supported for %s mode", mode)
	}
	opts.ConfigPath = resolved
	return ud.Uninstall(ctx, loaded, opts)
}

func (e *Engine) Explain(ctx context.Context, configPath string, explicit bool, ipStr string, live bool) (ExplainReport, error) {
	return e.ExplainFlow(ctx, configPath, explicit, ipStr, policy.Flow{}, live)
}

// TunnelEvidence reads the detected interfaces and the ones currently present
// in the PF anchor. Only needed for an explicit tunnel query.
type TunnelEvidence interface {
	ExplainTunnels(policy.MacOSConfig) (detected, loaded []string, err error)
}

func (e *Engine) ExplainFlow(ctx context.Context, configPath string, explicit bool, ipStr string, flow policy.Flow, live bool) (ExplainReport, error) {
	if !flow.Valid() {
		return ExplainReport{}, fmt.Errorf("invalid connection parameters")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return ExplainReport{}, fmt.Errorf("invalid IP address %q: %w", ipStr, err)
	}
	if addr.Zone() != "" {
		return ExplainReport{}, fmt.Errorf("use --interface instead of a scoped address")
	}
	addr = addr.Unmap()
	resolved, _, _ := policy.ResolveConfigPath(configPath, explicit)
	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return ExplainReport{}, err
	}
	entries, opts, err := cfg.ExplainData()
	if err != nil {
		return ExplainReport{}, err
	}
	base := policy.ExplainFor(addr, entries, opts)
	verdict := cfg.ForFlow(base, flow, nil)
	rep := ExplainReport{
		Flow: flow, Evidence: "configuration",
		Config:    cfg.Path,
		Mode:      string(cfg.Mode),
		GuardMode: cfg.GuardMode(),
		Live:      live,
		Verdict:   verdict,
	}
	if live {
		d, err := e.Driver("explain --live", cfg.Mode)
		if err != nil {
			return ExplainReport{}, err
		}
		liveVerdict, err := d.ExplainLive(ctx, cfg, addr)
		if err != nil {
			return ExplainReport{}, err
		}
		var active []string
		rep.Evidence = "tcx_policy"
		if cfg.Mode == policy.ModeMacOS {
			rep.Evidence = "pf_direct_table_and_config"
			if flow.TunnelInterface() {
				t, ok := d.(TunnelEvidence)
				if !ok {
					return ExplainReport{}, fmt.Errorf("tunnel evidence unavailable")
				}
				detected, loaded, err := t.ExplainTunnels(*cfg.MacOS)
				if err != nil {
					return ExplainReport{}, err
				}
				verdict = cfg.ForFlow(base, flow, detected)
				rep.Verdict = verdict
				active = loaded
				rep.Evidence = "pf_tunnels_and_config"
			}
		}
		liveVerdict = cfg.ForFlow(liveVerdict, flow, active)
		match := liveVerdict.Decision == verdict.Decision &&
			liveVerdict.MatchedPrefix == verdict.MatchedPrefix &&
			liveVerdict.FlagMask == verdict.FlagMask
		rep.LiveCheck = &liveVerdict
		rep.LiveMatch = &match
	}
	rep.Origins = cfg.ConfiguredOrigins(rep.Verdict)
	if verdict.Decision == "deny_egress" && flow == (policy.Flow{}) && addr.Is4() && (rep.LiveMatch == nil || *rep.LiveMatch) {
		ip32 := netip.PrefixFrom(addr.Unmap(), 32).String()
		cfgArg := ""
		if cfg.Path != policy.DefaultConfigPath {
			cfgArg = " --config " + cfg.Path
		}
		prefix := "clatch"
		if cfg.Mode == policy.ModeMacOS {
			prefix = "sudo clatch"
		}
		rep.NextSteps = []string{
			fmt.Sprintf("To allow all ports for this IP, review the whitelist preview first: %s whitelist add %s%s", prefix, ip32, cfgArg),
		}
	}
	return rep, nil
}
