package engine

import (
	"context"
	"fmt"
	"net/netip"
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

// Status returns unified runtime status, gracefully reporting "unconfigured" when the default config is absent.
func (e *Engine) Status(ctx context.Context, configPath string, explicit bool) (StatusReport, error) {
	resolved, mode, exists := policy.ResolveConfigPath(configPath, explicit)
	if !exists {
		hostMode := mode
		if !explicit {
			hostMode = DefaultHostMode()
		}
		if !explicit {
			// Default config missing on a supported host OS: consistent unconfigured status!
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
		if _, ok := e.registry.DriverFor(hostMode); !ok {
			return StatusReport{}, ErrUnsupportedPlatform{Command: "status", Required: RequiredPlatform(hostMode)}
		}
		return StatusReport{}, fmt.Errorf("config file not found: %s", resolved)
	}
	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return StatusReport{}, err
	}
	d, err := e.Driver("status", cfg.Mode)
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

// Verify runs live guard verification for the resolved config.
func (e *Engine) Verify(ctx context.Context, configPath string, explicit bool) (VerifyReport, error) {
	resolved, mode, exists := policy.ResolveConfigPath(configPath, explicit)
	if !exists {
		if !explicit {
			mode = DefaultHostMode()
		}
		if _, err := e.Driver("guard verify", mode); err != nil {
			return VerifyReport{}, err
		}
		return VerifyReport{}, fmt.Errorf("config file not found: %s", resolved)
	}
	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return VerifyReport{}, err
	}
	d, err := e.Driver("guard verify", cfg.Mode)
	if err != nil {
		return VerifyReport{}, err
	}
	return d.Verify(ctx, cfg)
}

// Stats returns unified allow/deny packet counters for the resolved config.
func (e *Engine) Stats(ctx context.Context, configPath string, explicit bool) (StatsReport, error) {
	resolved, mode, exists := policy.ResolveConfigPath(configPath, explicit)
	if !exists {
		if !explicit {
			mode = DefaultHostMode()
		}
		if _, err := e.Driver("stats", mode); err != nil {
			return StatsReport{}, err
		}
		return StatsReport{}, fmt.Errorf("config file not found: %s", resolved)
	}
	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return StatsReport{}, err
	}
	d, err := e.Driver("stats", cfg.Mode)
	if err != nil {
		return StatsReport{}, err
	}
	return d.Stats(ctx, cfg)
}

// Reload hot-reloads the live guard policy for any topology supporting reload.
func (e *Engine) Reload(ctx context.Context, configPath string, explicit bool) (policy.ReloadResult, error) {
	resolved, mode, exists := policy.ResolveConfigPath(configPath, explicit)
	if !exists {
		if !explicit {
			mode = DefaultHostMode()
		}
		if _, err := e.Driver("reload", mode); err != nil {
			return policy.ReloadResult{}, err
		}
		return policy.ReloadResult{}, fmt.Errorf("config file not found: %s", resolved)
	}
	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	d, err := e.Driver("reload", cfg.Mode)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	rd, ok := d.(ReloadDriver)
	if !ok {
		return policy.ReloadResult{}, fmt.Errorf("reload is not supported for %s mode", cfg.Mode)
	}
	return rd.Reload(ctx, cfg)
}

// Uninstall previews or executes uninstall for the active platform/topology.
func (e *Engine) Uninstall(ctx context.Context, opts UninstallOptions, explicit bool) (UninstallReport, error) {
	resolved, mode, exists := policy.ResolveConfigPath(opts.ConfigPath, explicit)
	var loaded *policy.LoadedConfig
	if exists {
		cfg, err := policy.LoadConfig(resolved)
		if err == nil {
			loaded = &cfg
			mode = cfg.Mode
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

// Explain evaluates an IP address offline (on any OS) and optionally verifies live kernel/PF enforcement.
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
		switch cfg.Mode {
		case policy.ModeMacOS:
			rep.NextSteps = []string{
				fmt.Sprintf("To allow direct egress to this IP: sudo clatch whitelist add %s%s --apply", ip32, cfgArg),
			}
		case policy.ModeRouted:
			rep.NextSteps = []string{
				fmt.Sprintf("To allow direct egress to this IP: clatch whitelist add %s%s --apply", ip32, cfgArg),
			}
		case policy.ModeSingleArm:
			if cfg.Single != nil && cfg.Single.IsNative() {
				rep.NextSteps = []string{
					fmt.Sprintf("To allow direct egress to this IP: clatch whitelist add %s%s --apply", ip32, cfgArg),
				}
			} else if cfg.Single != nil && cfg.Single.Proxy != nil {
				rep.NextSteps = []string{
					fmt.Sprintf("To allow direct egress to this IP: clatch whitelist add %s%s --apply", ip32, cfgArg),
				}
			}
		}
	}
	return rep, nil
}
