//go:build darwin

package macos

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func WithLock(stateDir string, action func() error) error {
	if stateDir == "" {
		stateDir = policy.DefaultMacOSStateDir
	}
	return system.WithLock(filepath.Join(stateDir, LockFileName), action)
}

func requireRoot(action string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges are required to %s (re-run with sudo): %w", action, os.ErrPermission)
	}
	return nil
}

func InstallPlan(cfgPath string) (PlanReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return PlanReport{}, err
	}
	tuns, err := DetectTUNDevices(cfg)
	if err != nil {
		return PlanReport{}, err
	}
	inlineRules, err := firewall.RenderMacOSPF(cfg, tuns, "")
	if err != nil {
		return PlanReport{}, err
	}
	if err := CheckPFSyntax(inlineRules); err != nil {
		return PlanReport{}, fmt.Errorf("rendered PF anchor failed syntax check: %w", err)
	}
	if err := CheckPFSyntax(firewall.RenderMacOSMainPF(cfg.Anchor, "")); err != nil {
		return PlanReport{}, fmt.Errorf("rendered PF main wrapper failed syntax check: %w", err)
	}
	count := cfg.DirectCount()
	report := PlanReport{
		Mode: ModeName, GuardMode: GuardModeName, Config: cfgPath, Policy: cfg.Policy,
		Anchor: cfg.Anchor, MainPF: cfg.MainPF, AnchorFile: cfg.AnchorFile, TableFile: cfg.TableFile,
		StateDir: cfg.StateDir, DirectNetworks: count, TUNDevices: nonNilStrings(tuns), SyntaxValid: true,
		Actions: []string{
			fmt.Sprintf("Write %d approved IPv4 direct prefixes to %s", count, cfg.TableFile),
			fmt.Sprintf("Write PF anchor ruleset to %s (anchor %q)", cfg.AnchorFile, cfg.Anchor),
			fmt.Sprintf("Write non-invasive main PF wrapper to %s (leaving %s untouched)", cfg.MainPF, appleSystemPFConf),
			fmt.Sprintf("Load %s and enable PF reference token via `pfctl -E`", cfg.MainPF),
			"Arm automatic rollback timer until `clatch install confirm` is run",
		},
	}
	if len(tuns) == 0 {
		report.Warnings = append(report.Warnings, "No active Mihomo/proxy utun matched tun.match_cidrs; applying now will fail-closed to approved direct CIDRs and LAN only until `clatch reload` is run after starting TUN.")
	}
	return report, nil
}

func InstallApply(cfgPath string, trialSeconds int) (ApplyReport, error) {
	if err := requireRoot("modify macOS PF rules"); err != nil {
		return ApplyReport{}, err
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return ApplyReport{}, err
	}
	if trialSeconds < 0 {
		trialSeconds = defaultTrialSecs
	}
	var report ApplyReport
	err = WithLock(cfg.StateDir, func() error {
		clearPauseLocked(cfgPath, cfg.StateDir)
		tuns, err := DetectTUNDevices(cfg)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
			return fmt.Errorf("create state dir %s: %w", cfg.StateDir, err)
		}
		if err := stageAndWritePFFiles(cfg, tuns, true, CheckPFFileSyntax); err != nil {
			return err
		}
		if err := LoadMainPF(cfg.MainPF); err != nil {
			return fmt.Errorf("load main PF wrapper: %w", err)
		}
		if cfg.LogDeniedEnabled() {
			_ = EnsurePFLogInterface("pflog0")
		}
		token, err := ensurePFTokenLocked(cfg, false)
		if err != nil {
			_ = FlushAnchor(cfg.Anchor)
			_ = LoadMainPF(appleSystemPFConf)
			return err
		}
		report = ApplyReport{
			Mode: ModeName, GuardMode: GuardModeName, Config: cfgPath, Policy: cfg.Policy,
			Anchor: cfg.Anchor, DirectNetworks: cfg.DirectCount(), TUNDevices: nonNilStrings(tuns),
			PFToken: token, TrialSeconds: trialSeconds,
			RollbackCommand: fmt.Sprintf("sudo clatch install rollback --config %s", cfgPath),
		}
		if trialSeconds > 0 {
			cancelExistingWatchdog(cfg.StateDir)
			now := time.Now().UTC()
			nonce := randomNonce()
			pending := PendingInstall{
				Nonce: nonce, ConfigPath: cfgPath, Anchor: cfg.Anchor,
				AppliedAt: now.Format(time.RFC3339), RollbackAt: now.Add(time.Duration(trialSeconds) * time.Second).Format(time.RFC3339),
				TrialSeconds: trialSeconds,
			}
			pid, wErr := startRollbackWatchdog(cfgPath, nonce, trialSeconds)
			if wErr != nil {
				return fmt.Errorf("start rollback watchdog: %w", wErr)
			}
			pending.WatchdogPID = pid
			report.WatchdogPID = pid
			if err := system.WriteJSONAtomic(filepath.Join(cfg.StateDir, pendingFileName), pending, 0600); err != nil {
				terminateWatchdogPID(pid)
				return fmt.Errorf("persist pending install state: %w", err)
			}
			report.RollbackAt = pending.RollbackAt
			report.ConfirmCommand = fmt.Sprintf("sudo clatch install confirm --config %s", cfgPath)
		}
		return nil
	})
	return report, err
}

func ensurePFTokenLocked(cfg policy.MacOSConfig, forceReenable bool) (string, error) {
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return "", fmt.Errorf("create state dir %s: %w", cfg.StateDir, err)
	}
	tokenPath := filepath.Join(cfg.StateDir, tokenFileName)
	existing := readTrimmedFile(tokenPath)
	if existing != "" && !forceReenable {
		return existing, nil
	}
	if existing != "" {
		_ = DisablePFToken(existing)
		_ = os.Remove(tokenPath)
	}
	token, err := EnablePF()
	if err != nil {
		return "", fmt.Errorf("enable PF: %w", err)
	}
	if token != "" {
		if err := system.WriteAtomic(tokenPath, []byte(token+"\n"), 0600); err != nil {
			_ = DisablePFToken(token)
			return "", fmt.Errorf("persist PF token %s: %w", tokenPath, err)
		}
	}
	return token, nil
}

func InstallConfirm(cfgPath string) (ConfirmReport, error) {
	if err := requireRoot("confirm macOS PF guard installation"); err != nil {
		return ConfirmReport{}, err
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return ConfirmReport{}, err
	}
	var report ConfirmReport
	err = WithLock(cfg.StateDir, func() error {
		pending, ok := readPendingInstall(cfg.StateDir)
		if !ok {
			report = ConfirmReport{Confirmed: true, Anchor: cfg.Anchor, Message: "No pending rollback timer found; guard is already confirmed."}
			return nil
		}
		if err := os.Remove(filepath.Join(cfg.StateDir, pendingFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if pending.WatchdogPID > 0 {
			terminateWatchdogPID(pending.WatchdogPID)
		}
		report = ConfirmReport{Confirmed: true, Anchor: cfg.Anchor, WatchdogPID: pending.WatchdogPID, Message: "Rollback timer disarmed; macOS PF guard confirmed."}
		return nil
	})
	return report, err
}

func InstallRollback(cfgPath string) (RollbackReport, error) {
	if err := requireRoot("roll back macOS PF rules"); err != nil {
		return RollbackReport{}, err
	}
	anchor, stateDir := policy.DefaultMacOSAnchor, policy.DefaultMacOSStateDir
	if cfg, err := policy.ReadMacOSConfig(cfgPath); err == nil {
		anchor, stateDir = cfg.Anchor, cfg.StateDir
	}
	var report RollbackReport
	err := WithLock(stateDir, func() error {
		var rErr error
		report, rErr = installRollbackLocked(anchor, stateDir)
		return rErr
	})
	return report, err
}

func installRollbackLocked(anchor, stateDir string) (RollbackReport, error) {
	cancelExistingWatchdog(stateDir)
	_ = os.Remove(filepath.Join(stateDir, pendingFileName))
	report := RollbackReport{Anchor: anchor}
	var errs []error
	if err := FlushAnchor(anchor); err == nil {
		report.AnchorFlushed = true
	} else {
		errs = append(errs, fmt.Errorf("flush anchor %s: %w", anchor, err))
	}
	if err := LoadMainPF(appleSystemPFConf); err == nil {
		report.SystemPFRestore = true
	} else {
		errs = append(errs, fmt.Errorf("restore %s: %w", appleSystemPFConf, err))
	}
	tokenPath := filepath.Join(stateDir, tokenFileName)
	if token := readTrimmedFile(tokenPath); token != "" {
		if err := DisablePFToken(token); err == nil {
			report.TokenReleased = true
		} else {
			errs = append(errs, fmt.Errorf("release PF token: %w", err))
		}
		_ = os.Remove(tokenPath)
	}
	report.RolledBack = report.AnchorFlushed && report.SystemPFRestore
	if report.RolledBack {
		report.Message = "Clatch PF anchor flushed and /etc/pf.conf restored."
		return report, nil
	}
	report.Message = "Partial rollback completed; inspect `pfctl -s info` and `pfctl -sr`."
	return report, fmt.Errorf("rollback did not complete cleanly: %w", errors.Join(errs...))
}

func Reload(cfgPath string) (policy.ReloadResult, error) {
	if err := requireRoot("reload macOS PF guard"); err != nil {
		return policy.ReloadResult{}, err
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	return reloadConfig(cfgPath, cfg, false)
}

func reloadConfig(cfgPath string, cfg policy.MacOSConfig, reenablePF bool) (policy.ReloadResult, error) {
	var res policy.ReloadResult
	err := WithLock(cfg.StateDir, func() error {
		var rErr error
		res, rErr = reloadConfigLocked(cfgPath, cfg, reenablePF)
		return rErr
	})
	return res, err
}

func reloadConfigLocked(cfgPath string, cfg policy.MacOSConfig, reenablePF bool) (policy.ReloadResult, error) {
	if reenablePF {
		if _, err := ensurePFTokenLocked(cfg, true); err != nil {
			return policy.ReloadResult{}, err
		}
	}
	tuns, err := DetectTUNDevices(cfg)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	attached, err := HasMainAnchor(cfg.Anchor)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	if err := stageAndWritePFFiles(cfg, tuns, !attached, CheckPFFileSyntax); err != nil {
		return policy.ReloadResult{}, err
	}
	if !attached {
		if err := LoadMainPF(cfg.MainPF); err != nil {
			return policy.ReloadResult{}, err
		}
	} else if err := LoadAnchor(cfg.Anchor, cfg.AnchorFile); err != nil {
		return policy.ReloadResult{}, err
	}
	if err := ReplaceTable(cfg.Anchor, firewall.PFDirectTable, cfg.TableFile); err != nil {
		return policy.ReloadResult{}, fmt.Errorf("replace PF table <%s>: %w", firewall.PFDirectTable, err)
	}
	return policy.ReloadResult{
		Config: cfgPath, Policy: cfg.Policy, DirectNetworks: cfg.DirectCount(),
		PFApplied: true, Anchor: cfg.Anchor, TUNDevices: nonNilStrings(tuns),
	}, nil
}

func clearPauseLocked(cfgPath, stateDir string) {
	locs := pause.LocationsFor(policy.ModeMacOS, cfgPath, stateDir)
	if prev, err := pause.Inspect(locs, time.Now()); err == nil && prev.State.WatchdogPID > 0 {
		pause.CancelWatchdog(prev.State.WatchdogPID)
	}
	_ = pause.Clear(locs)
}

// Pause suspends the macOS PF egress guard without removing configuration or LaunchDaemon files.
func Pause(cfgPath string, opts engine.PauseOptions) (engine.PauseReport, error) {
	if err := requireRoot("pause macOS PF guard"); err != nil {
		return engine.PauseReport{}, err
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return engine.PauseReport{}, err
	}
	if !opts.UntilResume && opts.Duration <= 0 {
		opts.Duration = pause.DefaultDuration
	}
	var report engine.PauseReport
	err = WithLock(cfg.StateDir, func() error {
		now := time.Now().UTC()
		locs := pause.LocationsFor(policy.ModeMacOS, cfgPath, cfg.StateDir)
		prev, _ := pause.Inspect(locs, now)
		if prev.State.WatchdogPID > 0 {
			pause.CancelWatchdog(prev.State.WatchdogPID)
		}

		st := pause.State{
			Schema:     pause.SchemaVersion,
			Nonce:      pause.NewNonce(),
			Mode:       ModeName,
			ConfigPath: cfgPath,
			PausedAt:   now.Format(time.RFC3339),
			Persist:    opts.Persist,
			Reason:     opts.Reason,
		}
		if !opts.UntilResume && opts.Duration > 0 {
			st.ExpiresAt = now.Add(opts.Duration).Format(time.RFC3339)
		}
		if _, err := pause.Write(locs, st); err != nil {
			return err
		}

		var actions, warnings []string
		if rb, rbErr := installRollbackLocked(cfg.Anchor, cfg.StateDir); rbErr != nil {
			warnings = append(warnings, fmt.Sprintf("PF rollback warning: %v", rbErr))
		} else {
			if rb.AnchorFlushed {
				actions = append(actions, fmt.Sprintf("flushed PF anchor %q", cfg.Anchor))
			}
			if rb.SystemPFRestore {
				actions = append(actions, fmt.Sprintf("restored %s", appleSystemPFConf))
			}
			if rb.TokenReleased {
				actions = append(actions, "released PF enable reference token")
			}
		}
		if opts.StopCapture {
			warnings = append(warnings, "macOS proxy TUN interfaces are managed externally; only the PF egress guard was paused")
		}
		if !opts.UntilResume && opts.Duration > 0 {
			if pid, wErr := pause.StartWatchdog(cfgPath, st.Nonce, opts.Duration); wErr != nil {
				warnings = append(warnings, fmt.Sprintf("auto-resume timer could not be started: %v", wErr))
			} else {
				st.WatchdogPID = pid
				_, _ = pause.Write(locs, st)
				actions = append(actions, fmt.Sprintf("armed auto-resume timer for %s (pid %d)", pause.FormatRemaining(opts.Duration), pid))
			}
		}
		report = engine.PauseReport{
			Mode:          ModeName,
			GuardMode:     GuardModeName,
			Config:        cfgPath,
			Paused:        true,
			AlreadyPaused: prev.Active,
			PausedAt:      st.PausedAt,
			ExpiresAt:     st.ExpiresAt,
			Persist:       st.Persist,
			Reason:        st.Reason,
			WatchdogPID:   st.WatchdogPID,
			Actions:       actions,
			Warnings:      warnings,
		}
		if !opts.UntilResume && opts.Duration > 0 {
			report.Remaining = pause.FormatRemaining(opts.Duration)
		}
		return nil
	})
	return report, err
}

// Resume clears the macOS pause lease and re-enables PF anchor enforcement.
func Resume(cfgPath string, opts engine.ResumeOptions) (engine.ResumeReport, error) {
	if err := requireRoot("resume macOS PF guard"); err != nil {
		return engine.ResumeReport{}, err
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return engine.ResumeReport{}, err
	}
	var report engine.ResumeReport
	err = WithLock(cfg.StateDir, func() error {
		locs := pause.LocationsFor(policy.ModeMacOS, cfgPath, cfg.StateDir)
		prev, _ := pause.Inspect(locs, time.Now())
		wasPaused := prev.Active || prev.Expired
		if opts.ExpectedNonce != "" {
			if !wasPaused || prev.State.Nonce != opts.ExpectedNonce {
				report = engine.ResumeReport{
					Mode:      ModeName,
					GuardMode: GuardModeName,
					Config:    cfgPath,
					Resumed:   false,
					WasPaused: false,
					Skipped:   true,
				}
				return nil
			}
		}
		if prev.State.WatchdogPID > 0 && opts.ExpectedNonce == "" {
			pause.CancelWatchdog(prev.State.WatchdogPID)
		}
		if err := pause.Clear(locs); err != nil {
			return err
		}
		res, err := reloadConfigLocked(cfgPath, cfg, true)
		if err != nil {
			return err
		}
		report = engine.ResumeReport{
			Mode:      ModeName,
			GuardMode: GuardModeName,
			Config:    cfgPath,
			Resumed:   true,
			WasPaused: wasPaused,
			Actions: []string{
				fmt.Sprintf("reloaded PF anchor %q (%d direct CIDRs, tun=%v)", res.Anchor, res.DirectNetworks, res.TUNDevices),
			},
		}
		return nil
	})
	return report, err
}

var launchDaemonDir = "/Library/LaunchDaemons"

func launchDaemonPlistPath(anchor string) string {
	if anchor == "" {
		anchor = policy.DefaultMacOSAnchor
	}
	return filepath.Join(launchDaemonDir, anchor+".plist")
}

func Uninstall(cfgPath string, keepConfig, apply bool) (engine.UninstallReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return engine.UninstallReport{}, err
	}
	plistPath := launchDaemonPlistPath(cfg.Anchor)
	_, plistStatErr := os.Lstat(plistPath)
	hasPlist := plistStatErr == nil

	actions := make([]string, 0, 5)
	if hasPlist {
		actions = append(actions, fmt.Sprintf("Unload and remove LaunchDaemon %s", plistPath))
	}
	actions = append(actions,
		fmt.Sprintf("Flush PF anchor %q and restore %s", cfg.Anchor, appleSystemPFConf),
		fmt.Sprintf("Release saved PF enable token in %s", filepath.Join(cfg.StateDir, tokenFileName)),
		fmt.Sprintf("Remove generated PF files (%s, %s, %s)", cfg.MainPF, cfg.AnchorFile, cfg.TableFile),
	)
	report := engine.UninstallReport{
		Mode: ModeName, GuardMode: GuardModeName, Config: cfgPath, Anchor: cfg.Anchor,
		Applied: apply, KeepConfig: keepConfig,
		Actions: actions,
	}
	if !keepConfig {
		report.Actions = append(report.Actions, fmt.Sprintf("Remove %s", cfgPath))
	}
	if !apply {
		return report, nil
	}
	if err := requireRoot("uninstall macOS PF guard"); err != nil {
		return engine.UninstallReport{}, err
	}
	err = WithLock(cfg.StateDir, func() error {
		// Unload LaunchDaemon before flushing PF so `clatch watch` cannot auto-heal the anchor back in.
		if hasPlist {
			_, _ = system.Command("", "/bin/launchctl", "bootout", "system/"+cfg.Anchor)
			if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				report.Warnings = append(report.Warnings, fmt.Sprintf("remove %s: %v", plistPath, err))
			}
		}
		clearPauseLocked(cfgPath, cfg.StateDir)
		if _, rbErr := installRollbackLocked(cfg.Anchor, cfg.StateDir); rbErr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("rollback warning: %v", rbErr))
		}
		for _, p := range []string{cfg.MainPF, cfg.AnchorFile, cfg.TableFile} {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				report.Warnings = append(report.Warnings, fmt.Sprintf("remove %s: %v", p, err))
			}
		}
		if !keepConfig {
			if err := os.Remove(cfgPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				report.Warnings = append(report.Warnings, fmt.Sprintf("remove %s: %v", cfgPath, err))
			}
		}
		return nil
	})
	return report, err
}
