//go:build linux

package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func sumAllowDeny(counters map[string]uint64) (allow, deny uint64) {
	for k, v := range counters {
		if strings.HasPrefix(k, "allow_") {
			allow += v
		} else if strings.HasPrefix(k, "deny_") {
			deny += v
		}
	}
	return allow, deny
}

// SingleArmDriver adapts Linux single-arm systemd gateways to internal/engine.
type SingleArmDriver struct {
	UninstallFn func(opts engine.UninstallOptions) (engine.UninstallReport, error)
	LocalInfoFn func(cfg policy.Config) map[string]any
	Capture     CaptureHooks
}

func (SingleArmDriver) Mode() policy.Mode { return policy.ModeSingleArm }
func (SingleArmDriver) GuardMode() string { return "tcx+nftables" }

func (SingleArmDriver) Verify(_ context.Context, cfg policy.LoadedConfig) (engine.VerifyReport, error) {
	result, err := Verify(cfg.Path)
	rep := engine.VerifyReport{
		OK:        err == nil,
		Passed:    err == nil,
		Mode:      string(policy.ModeSingleArm),
		GuardMode: "tcx+nftables",
		Config:    cfg.Path,
		Details:   result,
	}
	if err != nil {
		rep.Issues = []string{err.Error()}
	}
	return rep, err
}

func (d SingleArmDriver) Status(_ context.Context, cfg policy.LoadedConfig) (engine.StatusReport, error) {
	c := *cfg.Single
	rep := engine.StatusReport{
		State:     "healthy",
		Mode:      string(policy.ModeSingleArm),
		GuardMode: "tcx+nftables",
		Config:    cfg.Path,
		Details:   map[string]any{"interface": c.Interface, "pins": c.Pins, "policy": c.ApprovedPolicy},
	}
	rep.Details["backend"] = c.Proxy.Kind
	rep.Details["mode"] = c.Proxy.Mode
	if approved, err := c.ReadApproved(); err != nil {
		rep.Issues = append(rep.Issues, "approved policy: "+err.Error())
	} else {
		rep.Details["direct_networks"] = len(approved.Prefixes)
		rep.Details["network_sha256"] = approved.NetworkSHA256
		if err := c.CheckSource(approved); err != nil {
			rep.Issues = append(rep.Issues, "policy source: "+err.Error())
		}
	}
	if info, err := Verify(cfg.Path); err != nil {
		rep.Details["guard_verified"] = false
		rep.Issues = append(rep.Issues, "live guard: "+err.Error())
	} else {
		rep.Details["guard_verified"] = true
		rep.Details["guard"] = info
	}
	if pending, err := PendingPolicy(c, cfg.Path); err == nil && pending != nil {
		rep.Details["pending_policy"] = pending
		rep.Issues = append(rep.Issues, "unfinished policy transaction pending commit or rollback")
	}
	if d.LocalInfoFn != nil {
		for k, v := range d.LocalInfoFn(c) {
			rep.Details[k] = v
		}
	}
	if len(rep.Issues) > 0 {
		rep.State = "degraded"
	}
	rep.Healthy = rep.State == "healthy"
	rep.Summary = fmt.Sprintf("Linux single-arm gateway on %s (%s)", c.Interface, rep.Details["backend"])
	return rep, nil
}

func (SingleArmDriver) Stats(_ context.Context, cfg policy.LoadedConfig) (engine.StatsReport, error) {
	counters, err := guard.Stats(cfg.Single.Pins)
	if err != nil {
		return engine.StatsReport{}, err
	}
	allow, deny := sumAllowDeny(counters)
	return engine.StatsReport{
		Mode:       string(policy.ModeSingleArm),
		GuardMode:  "tcx+nftables",
		Config:     cfg.Path,
		AllowTotal: allow,
		DenyTotal:  deny,
		Counters:   counters,
	}, nil
}

func (SingleArmDriver) ExplainLive(_ context.Context, cfg policy.LoadedConfig, addr netip.Addr) (policy.Verdict, error) {
	livePolicy, err := guard.ReadActivePolicy(cfg.Single.Pins)
	if err != nil {
		return policy.Verdict{}, err
	}
	rules, err := livePolicy.ToRuleSet()
	if err != nil {
		return policy.Verdict{}, err
	}
	return policy.Explain(addr, rules), nil
}

// Reload brings unified `clatch reload` support to Linux single-arm gateways.
func (d SingleArmDriver) Reload(_ context.Context, cfg policy.LoadedConfig) (policy.ReloadResult, error) {
	c := *cfg.Single
	// Atomically stage & commit through intersection if policy_source changed.
	approved, err := c.ReadApproved()
	if err == nil && c.CheckSource(approved) == nil {
		if _, vErr := Verify(cfg.Path); vErr != nil {
			if _, eErr := Ensure(cfg.Path, c.Interface); eErr != nil {
				return policy.ReloadResult{}, eErr
			}
		}
		if d.Capture.Refresh != nil {
			if rErr := d.Capture.Refresh(cfg.Path); rErr != nil {
				return policy.ReloadResult{}, rErr
			}
		}
		return policy.ReloadResult{
			Config: cfg.Path, Policy: c.Proxy.PolicySource,
			DirectNetworks: len(approved.Prefixes), NFTApplied: true,
		}, nil
	}
	if err != nil {
		return policy.ReloadResult{}, err
	}
	desiredBytes, err := os.ReadFile(c.Proxy.PolicySource)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	mode := os.FileMode(0600)
	if info, statErr := os.Stat(c.Proxy.PolicySource); statErr == nil {
		mode = info.Mode().Perm()
	}
	txParent, err := os.MkdirTemp("", "clatch-reload-tx-*")
	if err != nil {
		return policy.ReloadResult{}, err
	}
	defer os.RemoveAll(txParent)

	desiredPath := filepath.Join(txParent, "desired-policy.json")
	if err := system.WriteAtomic(desiredPath, desiredBytes, 0600); err != nil {
		return policy.ReloadResult{}, err
	}
	txDir := filepath.Join(txParent, "tx")

	// Restore the currently approved source temporarily so stagePolicy validates cleanly
	// against the live guard, then swap in the desired source before commit.
	oldSource := append(append([]byte(nil), approved.SourcePolicy...), '\n')
	if err := system.WriteAtomic(c.Proxy.PolicySource, oldSource, mode); err != nil {
		return policy.ReloadResult{}, err
	}
	if _, err := PolicyTransaction("stage", cfg.Path, txDir, desiredPath, ""); err != nil {
		_ = system.WriteAtomic(c.Proxy.PolicySource, desiredBytes, mode)
		return policy.ReloadResult{}, err
	}
	if err := system.WriteAtomic(c.Proxy.PolicySource, desiredBytes, mode); err != nil {
		_ = system.WriteAtomic(c.Proxy.PolicySource, oldSource, mode)
		_, _ = PolicyTransaction("rollback", cfg.Path, txDir, "", "")
		return policy.ReloadResult{}, err
	}
	if _, err := PolicyTransaction("commit", cfg.Path, txDir, "", ""); err != nil {
		_ = system.WriteAtomic(c.Proxy.PolicySource, oldSource, mode)
		_, rbErr := PolicyTransaction("rollback", cfg.Path, txDir, "", "")
		return policy.ReloadResult{}, errors.Join(err, rbErr)
	}
	if d.Capture.Refresh != nil {
		if rErr := d.Capture.Refresh(cfg.Path); rErr != nil {
			// Roll back guard + approved policy cleanly if live capture refresh failed,
			// so source-policy.json and approved-policy.json never diverge.
			rbParent, rbDirErr := os.MkdirTemp("", "clatch-reload-rb-*")
			if rbDirErr == nil {
				defer os.RemoveAll(rbParent)
				oldPath := filepath.Join(rbParent, "old-policy.json")
				rbTx := filepath.Join(rbParent, "tx")
				if wErr := system.WriteAtomic(oldPath, oldSource, 0600); wErr == nil {
					if _, sErr := PolicyTransaction("stage", cfg.Path, rbTx, oldPath, ""); sErr == nil {
						if w2Err := system.WriteAtomic(c.Proxy.PolicySource, oldSource, mode); w2Err == nil {
							_, _ = PolicyTransaction("commit", cfg.Path, rbTx, "", "")
						}
					}
				}
			}
			return policy.ReloadResult{}, rErr
		}
	}
	fresh, _ := c.ReadApproved()
	return policy.ReloadResult{
		Config: cfg.Path, Policy: c.Proxy.PolicySource,
		DirectNetworks: len(fresh.Prefixes), NFTApplied: true,
	}, nil
}

func (d SingleArmDriver) Uninstall(_ context.Context, _ *policy.LoadedConfig, opts engine.UninstallOptions) (engine.UninstallReport, error) {
	if d.UninstallFn == nil {
		return engine.UninstallReport{}, fmt.Errorf("uninstall handler not registered")
	}
	return d.UninstallFn(opts)
}

func (d SingleArmDriver) Pause(_ context.Context, cfg policy.LoadedConfig, opts engine.PauseOptions) (engine.PauseReport, error) {
	return PauseSingleArm(*cfg.Single, cfg.Path, opts, d.Capture)
}

func (d SingleArmDriver) Resume(_ context.Context, cfg policy.LoadedConfig, opts engine.ResumeOptions) (engine.ResumeReport, error) {
	return ResumeSingleArm(*cfg.Single, cfg.Path, opts, d.Capture)
}

// RoutedDriver adapts OpenWrt / Linux routed-WAN gateways to internal/engine.
type RoutedDriver struct {
	Capture CaptureHooks
}

func (RoutedDriver) Mode() policy.Mode { return policy.ModeRouted }
func (RoutedDriver) GuardMode() string { return "tcx+nftables" }

func (RoutedDriver) Verify(_ context.Context, cfg policy.LoadedConfig) (engine.VerifyReport, error) {
	status, err := RoutedStatus(cfg.Path)
	ok := err == nil && status.State == "healthy"
	rep := engine.VerifyReport{
		OK:        ok,
		Passed:    ok,
		Mode:      string(policy.ModeRouted),
		GuardMode: "tcx+nftables",
		Config:    cfg.Path,
		Issues:    status.Issues,
		Details: map[string]any{
			"policy":          status.Policy,
			"direct_networks": status.DirectNetworks,
			"uplinks":         status.Uplinks,
		},
	}
	if err != nil {
		return rep, err
	}
	if !ok {
		return rep, fmt.Errorf("routed gateway verification failed: %s", strings.Join(status.Issues, "; "))
	}
	return rep, nil
}

func (RoutedDriver) Status(_ context.Context, cfg policy.LoadedConfig) (engine.StatusReport, error) {
	status, err := RoutedStatus(cfg.Path)
	if err != nil {
		return engine.StatusReport{}, err
	}
	var warnings []string
	warnings = append(warnings, status.Warnings...)
	if w := status.WANPins.Warning(); w != "" {
		warnings = append(warnings, w)
	}
	return engine.StatusReport{
		State:     status.State,
		Healthy:   status.State == "healthy",
		Mode:      string(policy.ModeRouted),
		GuardMode: "tcx+nftables",
		Config:    cfg.Path,
		Summary:   fmt.Sprintf("Routed WAN gateway (%d uplinks, %d direct CIDRs)", len(status.Uplinks), status.DirectNetworks),
		Issues:    status.Issues,
		Warnings:  warnings,
		Details: map[string]any{
			"wan_pins":                 status.WANPins,
			"common":                   status.Common,
			"policy":                   status.Policy,
			"direct_networks":          status.DirectNetworks,
			"lan_devices":              status.LANDevices,
			"proxy_device":             status.ProxyDevice,
			"unmanaged_egress_devices": status.UnmanagedEgressDevices,
			"uplinks":                  status.Uplinks,
		},
	}, nil
}

func (RoutedDriver) Stats(_ context.Context, cfg policy.LoadedConfig) (engine.StatsReport, error) {
	uplinks, err := RoutedUplinkStats(cfg.Path)
	if err != nil {
		return engine.StatsReport{}, err
	}
	agg := make(map[string]uint64)
	var allow, deny uint64
	for _, counters := range uplinks {
		a, d := sumAllowDeny(counters)
		allow += a
		deny += d
		for k, v := range counters {
			agg[k] += v
		}
	}
	return engine.StatsReport{
		Mode:       string(policy.ModeRouted),
		GuardMode:  "tcx+nftables",
		Config:     cfg.Path,
		AllowTotal: allow,
		DenyTotal:  deny,
		Counters:   agg,
		Uplinks:    uplinks,
	}, nil
}

func (RoutedDriver) ExplainLive(_ context.Context, cfg policy.LoadedConfig, addr netip.Addr) (policy.Verdict, error) {
	pinsList, err := AttachedRoutedPins(*cfg.Routed)
	if err != nil {
		return policy.Verdict{}, err
	}
	var first policy.Verdict
	for i, pins := range pinsList {
		livePolicy, err := guard.ReadActivePolicy(pins)
		if err != nil {
			return policy.Verdict{}, err
		}
		rules, err := livePolicy.ToRuleSet()
		if err != nil {
			return policy.Verdict{}, err
		}
		v := policy.Explain(addr, rules)
		if i == 0 {
			first = v
		} else if v.Decision != first.Decision || v.MatchedPrefix != first.MatchedPrefix || v.FlagMask != first.FlagMask {
			return policy.Verdict{}, fmt.Errorf("live TCX policy differs across attached uplinks (check `clatch status` and run `clatch reload`)")
		}
	}
	return first, nil
}

func (RoutedDriver) Reload(_ context.Context, cfg policy.LoadedConfig) (policy.ReloadResult, error) {
	return ReloadRouted(cfg.Path)
}

// Uninstall cleanly restores OpenWrt UCI uplink protocols, stops active routed TPROXY,
// removes netifd hooks, detaches WAN TCX pins, and removes the routed nftables table.
func (d RoutedDriver) Uninstall(_ context.Context, cfg *policy.LoadedConfig, opts engine.UninstallOptions) (engine.UninstallReport, error) {
	if os.Geteuid() != 0 {
		return engine.UninstallReport{}, fmt.Errorf("uninstall requires root: %w", os.ErrPermission)
	}
	rep := engine.UninstallReport{
		Mode:       string(policy.ModeRouted),
		GuardMode:  "tcx+nftables",
		Config:     opts.ConfigPath,
		Applied:    opts.Apply,
		KeepConfig: opts.KeepConfig,
	}

	type uciRestore struct {
		network string
		from    string
		to      string
	}
	var uciRestores []uciRestore
	if cfg != nil && cfg.Routed != nil && hasNetifdUCI() {
		for _, u := range cfg.Routed.Uplinks {
			if raw, err := system.Command("", "uci", "-q", "get", "network."+u.Network+".proto"); err == nil {
				switch proto := strings.TrimSpace(string(raw)); proto {
				case "clatch_dhcp":
					uciRestores = append(uciRestores, uciRestore{network: u.Network, from: proto, to: "dhcp"})
				case "clatch_static":
					uciRestores = append(uciRestores, uciRestore{network: u.Network, from: proto, to: "static"})
				}
			}
		}
	}
	for _, r := range uciRestores {
		rep.Actions = append(rep.Actions, fmt.Sprintf("restore UCI network.%s.proto from %s to %s", r.network, r.from, r.to))
	}
	if len(uciRestores) > 0 {
		rep.Actions = append(rep.Actions, "commit UCI network configuration and reload /etc/init.d/network")
	}

	protoScripts := []string{"/lib/netifd/proto/clatch_static.sh", "/lib/netifd/proto/clatch_dhcp.sh"}
	for _, p := range protoScripts {
		if _, err := os.Lstat(p); err == nil {
			rep.Actions = append(rep.Actions, "remove "+p)
		}
	}
	if cfg != nil && cfg.Routed != nil {
		for _, u := range cfg.Routed.Uplinks {
			if pins, err := wanPinsFor(u.Device); err == nil {
				if _, err := os.Lstat(filepath.Join(pins, "link")); err == nil {
					rep.Actions = append(rep.Actions, fmt.Sprintf("detach WAN TCX link on %s (%s)", u.Device, pins))
				}
			}
		}
	}
	rep.Actions = append(rep.Actions, fmt.Sprintf("delete nftables table inet %s", firewall.RoutedTableName))
	if !opts.KeepConfig && opts.ConfigPath != "" {
		if _, err := os.Lstat(opts.ConfigPath); err == nil {
			rep.Actions = append(rep.Actions, "remove "+opts.ConfigPath)
		}
	}
	if !opts.Apply {
		return rep, nil
	}

	// Stop active routed TPROXY outside WithRoutedLock so ip rules, routes, and state file are cleaned without lock nesting.
	if d.Capture.Stop != nil {
		if sc, err := d.Capture.Stop(); err != nil {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("stop routed TPROXY capture: %v", err))
		} else if sc != nil {
			rep.Actions = append(rep.Actions, fmt.Sprintf("stopped %s capture (port %d)", sc.Kind, sc.Port))
		}
	}

	err := WithRoutedLock(func() error {
		clearPauseNoLock(pause.LocationsFor(policy.ModeRouted, opts.ConfigPath, ""))
		uciChanged := false
		for _, r := range uciRestores {
			if _, err := system.Command("", "uci", "set", fmt.Sprintf("network.%s.proto=%s", r.network, r.to)); err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("restore UCI network.%s.proto: %v", r.network, err))
			} else {
				uciChanged = true
			}
		}
		if uciChanged {
			if _, err := system.Command("", "uci", "commit", "network"); err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("uci commit network: %v", err))
			}
		}
		if cfg != nil && cfg.Routed != nil {
			for _, u := range cfg.Routed.Uplinks {
				if pins, err := wanPinsFor(u.Device); err == nil {
					if _, statErr := os.Lstat(filepath.Join(pins, "link")); statErr == nil {
						if err := guard.DetachWAN(u.Device, pins); err != nil {
							rep.Warnings = append(rep.Warnings, fmt.Sprintf("detach %s: %v", u.Device, err))
						}
					}
				}
			}
		}
		_ = firewall.DeleteTable(firewall.RoutedTableName)
		if cfg != nil && cfg.Routed != nil && routedQuarantineEnabled(*cfg.Routed) {
			if err := applyQuarantineDevices(nil); err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("clear routed quarantine: %v", err))
			}
		}
		_ = firewall.DeleteTable(firewall.RoutedTPROXYTableName)
		for _, p := range append(protoScripts, routedFingerprint, legacyRoutedFingerprint) {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("remove %s: %v", p, err))
			}
		}
		if uciChanged {
			if _, err := system.Command("", "/etc/init.d/network", "reload"); err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("reload /etc/init.d/network: %v", err))
			}
		}
		if !opts.KeepConfig && opts.ConfigPath != "" {
			if err := os.Remove(opts.ConfigPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("remove %s: %v", opts.ConfigPath, err))
			}
		}
		return nil
	})
	return rep, err
}

func (d RoutedDriver) Pause(_ context.Context, cfg policy.LoadedConfig, opts engine.PauseOptions) (engine.PauseReport, error) {
	return PauseRouted(*cfg.Routed, cfg.Path, opts, d.Capture)
}

func (d RoutedDriver) Resume(_ context.Context, cfg policy.LoadedConfig, opts engine.ResumeOptions) (engine.ResumeReport, error) {
	return ResumeRouted(*cfg.Routed, cfg.Path, opts, d.Capture)
}

func (RoutedDriver) ReconcileOnce(_ context.Context, cfg policy.LoadedConfig, _ engine.WatchOptions, _ bool) engine.WatchEvent {
	now := time.Now().UTC().Format(time.RFC3339)
	rc := *cfg.Routed
	ev := engine.WatchEvent{Timestamp: now, Mode: string(policy.ModeRouted), DirectNetworks: len(rc.DirectPrefixes())}
	status, err := RoutedStatus(cfg.Path)
	if err == nil && status.State == "healthy" {
		ev.Action = "steady"
		ev.Detail = fmt.Sprintf("all %d uplink(s) and nftables aligned", len(status.Uplinks))
		return ev
	}
	if _, rErr := ReloadRouted(cfg.Path); rErr != nil {
		ev.Action = "error"
		ev.Detail = fmt.Sprintf("reload failed: %v", rErr)
		return ev
	}
	ev.Action = "reloaded"
	ev.Detail = "reconciled routed-WAN eBPF maps and nftables"
	return ev
}

// ManageSingleArmStandaloneWhitelist edits policy_source and applies via atomic two-phase reload.
func ManageSingleArmStandaloneWhitelist(cfg policy.LoadedConfig, req policy.DirectWhitelistRequest) (policy.DirectWhitelistResult, error) {
	return policy.ManageLoadedWhitelist(cfg, req, func(path string) (policy.ReloadResult, error) {
		fresh, err := policy.LoadConfig(path)
		if err != nil {
			return policy.ReloadResult{}, err
		}
		return SingleArmDriver{}.Reload(context.Background(), fresh)
	})
}

// VerifyActivePolicy is exported for deploy upgrade pre-checks without duplicating config sniffing.
func VerifyActivePolicy(cfg policy.LoadedConfig) error {
	ctx := context.Background()
	if cfg.Mode == policy.ModeRouted {
		_, err := RoutedDriver{}.Verify(ctx, cfg)
		return err
	}
	_, err := SingleArmDriver{}.Verify(ctx, cfg)
	return err
}
