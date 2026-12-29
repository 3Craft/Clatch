//go:build darwin

package macos

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

// Driver adapts macOS PF operations to the platform-agnostic engine.
type Driver struct{}

func NewDriver() Driver { return Driver{} }

func (Driver) Mode() policy.Mode { return policy.ModeMacOS }
func (Driver) GuardMode() string { return GuardModeName }

func verifyConfig(cfgPath string, cfg policy.MacOSConfig, checkTable bool) (VerifyReport, error) {
	report := VerifyReport{
		Mode:             ModeName,
		GuardMode:        GuardModeName,
		Config:           cfgPath,
		Anchor:           cfg.Anchor,
		ExpectedNetworks: cfg.DirectCount(),
	}
	tuns, err := DetectTUNDevices(cfg)
	if err != nil {
		return report, err
	}
	report.DetectedTUNDevices = nonNilStrings(tuns)

	enabled, err := PFEnabled()
	if err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to query PF status: %v", err))
		return report, nil
	}
	report.PFEnabled = enabled
	if !enabled {
		report.Issues = append(report.Issues, "PF is currently disabled in the kernel")
	}

	if attached, err := HasMainAnchor(cfg.Anchor); err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to inspect main PF ruleset: %v", err))
	} else {
		report.MainAnchorChecked = true
		report.MainAnchorAttached = attached
		if !attached {
			report.Issues = append(report.Issues, fmt.Sprintf("anchor %q is not attached in main PF ruleset", cfg.Anchor))
		}
	}

	if rules, err := ShowAnchorRules(cfg.Anchor); err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to read anchor %q rules: %v", cfg.Anchor, err))
	} else {
		report.AnchorRuleCount = len(rules)
		if len(rules) == 0 {
			report.Issues = append(report.Issues, fmt.Sprintf("anchor %q has no active rules", cfg.Anchor))
		}
		if hasUnboundTUNStateRule(rules) {
			report.Issues = append(report.Issues, "live PF has a TUN pass rule without interface-bound state; run `sudo clatch reload`")
		}
		if hasUnscopedDHCPRule(rules) {
			report.Issues = append(report.Issues, "live PF has an unscoped DHCP rule permitting public UDP :68 -> :67 egress; run `sudo clatch reload`")
		}
		report.AnchorTUNDevices = extractAnchorTUNs(rules)
	}

	if checkTable {
		if livePrefixes, err := ShowTable(cfg.Anchor, firewall.PFDirectTable); err != nil {
			report.Issues = append(report.Issues, fmt.Sprintf("unable to read live PF table <%s>: %v", firewall.PFDirectTable, err))
		} else {
			report.LiveTableNetworks = len(livePrefixes)
			expected := cfg.DirectPrefixes()
			report.TableMatchesPolicy = prefixSlicesEqual(expected, livePrefixes)
			if !report.TableMatchesPolicy {
				report.Issues = append(report.Issues, fmt.Sprintf("live PF table <%s> (%d entries) differs from policy.json (%d entries); run `sudo clatch reload`",
					firewall.PFDirectTable, len(livePrefixes), len(expected)))
			}
		}
	} else {
		report.TableMatchesPolicy = true
		report.LiveTableNetworks = report.ExpectedNetworks
	}

	report.TUNMatches = slices.Equal(report.DetectedTUNDevices, report.AnchorTUNDevices)
	if !report.TUNMatches {
		report.Issues = append(report.Issues, fmt.Sprintf("active proxy utun %v differs from PF anchor utun %v; run `sudo clatch reload`",
			report.DetectedTUNDevices, report.AnchorTUNDevices))
	}
	report.Passed = len(report.Issues) == 0
	if len(report.DetectedTUNDevices) == 0 {
		report.Warnings = append(report.Warnings, noTUNWarning(report.Passed))
	}
	return report, nil
}

func (Driver) Verify(_ context.Context, cfg policy.LoadedConfig) (engine.VerifyReport, error) {
	v, err := verifyConfig(cfg.Path, *cfg.MacOS, true)
	if err != nil {
		return engine.VerifyReport{}, err
	}
	return engine.VerifyReport{
		OK:        v.Passed,
		Passed:    v.Passed,
		Mode:      ModeName,
		GuardMode: GuardModeName,
		Config:    cfg.Path,
		Issues:    v.Issues,
		Details: map[string]any{
			"anchor":               v.Anchor,
			"pf_enabled":           v.PFEnabled,
			"main_anchor_attached": v.MainAnchorAttached,
			"anchor_rule_count":    v.AnchorRuleCount,
			"expected_networks":    v.ExpectedNetworks,
			"live_table_networks":  v.LiveTableNetworks,
			"table_matches_policy": v.TableMatchesPolicy,
			"detected_tun_devices": v.DetectedTUNDevices,
			"anchor_tun_devices":   v.AnchorTUNDevices,
			"tun_matches":          v.TUNMatches,
			"warnings":             v.Warnings,
		},
	}, nil
}

func (Driver) Status(_ context.Context, cfg policy.LoadedConfig) (engine.StatusReport, error) {
	v, err := verifyConfig(cfg.Path, *cfg.MacOS, true)
	if err != nil {
		return engine.StatusReport{}, err
	}
	pending, hasPending := readPendingInstall(cfg.MacOS.StateDir)
	state := classifyStatus(v, hasPending)
	details := map[string]any{
		"policy":       cfg.MacOS.Policy,
		"anchor":       cfg.MacOS.Anchor,
		"pf_token_set": readTrimmedFile(filepath.Join(cfg.MacOS.StateDir, tokenFileName)) != "",
		"verify":       v,
	}
	if hasPending {
		details["pending"] = pending
	}
	return engine.StatusReport{
		State:     state,
		Healthy:   v.Passed && !hasPending,
		Mode:      ModeName,
		GuardMode: GuardModeName,
		Config:    cfg.Path,
		Summary:   fmt.Sprintf("macOS PF anchor %s (%d direct CIDRs, tun=%v)", cfg.MacOS.Anchor, v.ExpectedNetworks, v.DetectedTUNDevices),
		Issues:    v.Issues,
		Warnings:  v.Warnings,
		Details:   details,
	}, nil
}

func (Driver) Stats(_ context.Context, cfg policy.LoadedConfig) (engine.StatsReport, error) {
	labels, err := ShowLabelStats(cfg.MacOS.Anchor)
	if err != nil {
		return engine.StatsReport{}, err
	}
	counters := make(map[string]uint64, len(labels))
	anyLabels := make(map[string]any, len(labels))
	var allowTotal, denyTotal uint64
	for name, c := range labels {
		counters[name] = c.Packets
		anyLabels[name] = c
		if strings.HasPrefix(name, "allow_") {
			allowTotal += c.Packets
		} else if strings.HasPrefix(name, "deny_") {
			denyTotal += c.Packets
		}
	}
	return engine.StatsReport{
		Mode:       ModeName,
		GuardMode:  GuardModeName,
		Config:     cfg.Path,
		AllowTotal: allowTotal,
		DenyTotal:  denyTotal,
		Counters:   counters,
		Anchor:     cfg.MacOS.Anchor,
		Labels:     anyLabels,
	}, nil
}

func (Driver) ExplainTunnels(cfg policy.MacOSConfig) ([]string, []string, error) {
	// The direct table was already checked by ExplainLive. Inspect the
	// attachment too, since a detached anchor can still contain pass rules.
	v, err := verifyConfig("", cfg, false)
	if err != nil {
		return nil, nil, err
	}
	if !v.PFEnabled || !v.MainAnchorChecked || !v.MainAnchorAttached || v.AnchorTUNDevices == nil {
		return nil, nil, errors.New("cannot verify active PF tunnel rules")
	}
	return v.DetectedTUNDevices, v.AnchorTUNDevices, nil
}

func (Driver) ExplainLive(_ context.Context, cfg policy.LoadedConfig, addr netip.Addr) (policy.Verdict, error) {
	return ExplainLive(addr, *cfg.MacOS)
}

func (Driver) Reload(_ context.Context, cfg policy.LoadedConfig) (policy.ReloadResult, error) {
	if err := requireRoot("reload macOS PF guard"); err != nil {
		return policy.ReloadResult{}, err
	}
	return reloadConfig(cfg.Path, *cfg.MacOS, false)
}

func (Driver) Uninstall(_ context.Context, cfg *policy.LoadedConfig, opts engine.UninstallOptions) (engine.UninstallReport, error) {
	if cfg == nil || cfg.MacOS == nil {
		return engine.UninstallReport{}, fmt.Errorf("macOS config not found: %s", opts.ConfigPath)
	}
	return Uninstall(cfg.Path, opts.KeepConfig, opts.Apply)
}

func (Driver) Pause(_ context.Context, cfg policy.LoadedConfig, opts engine.PauseOptions) (engine.PauseReport, error) {
	return Pause(cfg.Path, opts)
}

func (Driver) Resume(_ context.Context, cfg policy.LoadedConfig, opts engine.ResumeOptions) (engine.ResumeReport, error) {
	return Resume(cfg.Path, opts)
}

func (Driver) ReconcileOnce(ctx context.Context, cfg policy.LoadedConfig, _ engine.WatchOptions, fullVerify bool) engine.WatchEvent {
	now := time.Now().UTC().Format(time.RFC3339)
	mc := *cfg.MacOS
	ev := engine.WatchEvent{Timestamp: now, Mode: ModeName, Anchor: mc.Anchor, DirectNetworks: mc.DirectCount()}
	if err := requireRoot("watch and self-heal macOS PF guard"); err != nil {
		ev.Action = "error"
		ev.Detail = err.Error()
		return ev
	}
	v, err := verifyConfig(cfg.Path, mc, fullVerify)
	if err != nil {
		ev.Action = "error"
		ev.Detail = err.Error()
		return ev
	}
	ev.TUNDevices = v.DetectedTUNDevices
	if v.Passed {
		ev.Action = "steady"
		ev.Detail = "PF anchor, table, and TUN devices are aligned"
		return ev
	}
	res, err := reloadConfigContext(ctx, cfg.Path, mc, !v.PFEnabled)
	if errors.Is(err, pause.ErrPaused) {
		ev.Action, ev.Detail = "paused", err.Error()
		return ev
	}
	if err != nil {
		ev.Action = "error"
		ev.Detail = fmt.Sprintf("auto-heal failed: %v", err)
		return ev
	}
	ev.Action = "reloaded"
	ev.TUNDevices = res.TUNDevices
	ev.Detail = fmt.Sprintf("healed drift (%s)", strings.Join(v.Issues, "; "))
	return ev
}

// Verify checks live PF status, anchor attachment, table parity, and TUN alignment.
func Verify(cfgPath string) (VerifyReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return VerifyReport{}, err
	}
	return verifyConfig(cfgPath, cfg, true)
}

// ExplainLive checks addr against the live PF <clatch_direct4> table and LAN config.
func ExplainLive(addr netip.Addr, cfg policy.MacOSConfig) (policy.Verdict, error) {
	livePrefixes, err := ShowTable(cfg.Anchor, firewall.PFDirectTable)
	if err != nil {
		return policy.Verdict{}, err
	}
	liveEntries := policy.BuildDirectAndLANEntries(livePrefixes, cfg.LANPrefixes(), cfg.AllowLANEnabled())
	return policy.ExplainFor(addr, liveEntries, policy.ExplainOptions{
		Enforcement: policy.EnforcementMacOSPF,
		BlockLANDNS: cfg.BlockLANDNSEnabled(),
	}), nil
}

// Watch runs the engine watch loop using the macOS PF driver.
func Watch(ctx context.Context, opts WatchOptions) (engine.WatchEvent, error) {
	if err := requireRoot("watch and self-heal macOS PF guard"); err != nil {
		return engine.WatchEvent{}, err
	}
	reg := engine.NewRegistry()
	reg.Register(NewDriver())
	eng := engine.New(reg)
	err := eng.Watch(ctx, engine.WatchOptions{
		ConfigPath: opts.ConfigPath,
		Interval:   int(opts.Interval.Seconds()),
		Once:       opts.Once,
		SyncMihomo: opts.SyncMihomo,
		DNSServer:  opts.DNSServer,
		JSON:       opts.JSON,
	}, true, opts.Out)
	return engine.WatchEvent{}, err
}
