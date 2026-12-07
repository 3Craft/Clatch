package engine

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"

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
	return d.Status(ctx, cfg)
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
	rd, ok := d.(ReloadDriver)
	if !ok {
		return policy.ReloadResult{}, fmt.Errorf("reload is not supported for %s mode", cfg.Mode)
	}
	return rd.Reload(ctx, cfg)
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
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return ExplainReport{}, fmt.Errorf("invalid IP address %q: %w", ipStr, err)
	}
	resolved, _, _ := policy.ResolveConfigPath(configPath, explicit)
	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return ExplainReport{}, err
	}
	entries, opts, err := cfg.ExplainData()
	if err != nil {
		return ExplainReport{}, err
	}
	verdict := policy.ExplainFor(addr, entries, opts)
	rep := ExplainReport{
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
		match := liveVerdict.Decision == verdict.Decision &&
			liveVerdict.MatchedPrefix == verdict.MatchedPrefix &&
			liveVerdict.FlagMask == verdict.FlagMask
		rep.LiveCheck = &liveVerdict
		rep.LiveMatch = &match
	}
	if !verdict.AllowedDirect && addr.Is4() {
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
			fmt.Sprintf("To allow direct egress to this IP: %s whitelist add %s%s --apply", prefix, ip32, cfgArg),
		}
	}
	return rep, nil
}
