//go:build darwin

package macos

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

// WithLock serializes macOS PF lifecycle, watchdog, and upgrade mutations under stateDir.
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

// InstallPlan validates the config, detects active TUN interfaces, checks PF syntax, and previews actions.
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
	mainPF := firewall.RenderMacOSMainPF(cfg.Anchor, "")
	if err := CheckPFSyntax(mainPF); err != nil {
		return PlanReport{}, fmt.Errorf("rendered PF main wrapper failed syntax check: %w", err)
	}

	report := PlanReport{
		Mode:           ModeName,
		GuardMode:      GuardModeName,
		Config:         cfgPath,
		Policy:         cfg.Policy,
		Anchor:         cfg.Anchor,
		MainPF:         cfg.MainPF,
		AnchorFile:     cfg.AnchorFile,
		TableFile:      cfg.TableFile,
		StateDir:       cfg.StateDir,
		DirectNetworks: len(cfg.DirectPrefixes()),
		TUNDevices:     nonNilStrings(tuns),
		SyntaxValid:    true,
		Actions: []string{
			fmt.Sprintf("Write %d approved IPv4 direct prefixes to %s", len(cfg.DirectPrefixes()), cfg.TableFile),
			fmt.Sprintf("Write PF anchor ruleset to %s (anchor %q)", cfg.AnchorFile, cfg.Anchor),
			fmt.Sprintf("Write non-invasive main PF wrapper to %s (leaving %s untouched)", cfg.MainPF, appleSystemPFConf),
			fmt.Sprintf("Load %s and enable PF reference token via `pfctl -E`", cfg.MainPF),
			"Arm automatic rollback timer until `clatch install confirm` is run",
		},
	}
	if len(tuns) == 0 {
		report.Warnings = append(report.Warnings,
			"No active Mihomo/proxy utun matched tun.match_cidrs; applying now will fail-closed to approved direct CIDRs and LAN only until `clatch reload` is run after starting TUN.")
	}
	return report, nil
}

// InstallApply writes PF files, enables PF with a saved token, loads the anchor, and optionally arms rollback.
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
			Mode:            ModeName,
			GuardMode:       GuardModeName,
			Config:          cfgPath,
			Policy:          cfg.Policy,
			Anchor:          cfg.Anchor,
			DirectNetworks:  len(cfg.DirectPrefixes()),
			TUNDevices:      nonNilStrings(tuns),
			PFToken:         token,
			TrialSeconds:    trialSeconds,
			RollbackCommand: fmt.Sprintf("sudo clatch install rollback --config %s", cfgPath),
		}

		if trialSeconds > 0 {
			cancelExistingWatchdog(cfg.StateDir)
			now := time.Now().UTC()
			deadline := now.Add(time.Duration(trialSeconds) * time.Second)
			nonce := randomNonce()
			pending := PendingInstall{
				Nonce:        nonce,
				ConfigPath:   cfgPath,
				Anchor:       cfg.Anchor,
				AppliedAt:    now.Format(time.RFC3339),
				RollbackAt:   deadline.Format(time.RFC3339),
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
	if existing != "" && forceReenable {
		// Release stale reference token before acquiring a new one to avoid leaking PF refs.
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

// InstallConfirm disarms any active rollback timer and marks the current macOS PF guard as confirmed.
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
		pendingPath := filepath.Join(cfg.StateDir, pendingFileName)
		pending, ok := readPendingInstall(cfg.StateDir)
		if !ok {
			report = ConfirmReport{
				Confirmed: true,
				Anchor:    cfg.Anchor,
				Message:   "No pending rollback timer found; guard is already confirmed.",
			}
			return nil
		}
		if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if pending.WatchdogPID > 0 {
			terminateWatchdogPID(pending.WatchdogPID)
		}
		report = ConfirmReport{
			Confirmed:   true,
			Anchor:      cfg.Anchor,
			WatchdogPID: pending.WatchdogPID,
			Message:     "Rollback timer disarmed; macOS PF guard confirmed.",
		}
		return nil
	})
	return report, err
}

// InstallRollback flushes the Clatch PF anchor, restores /etc/pf.conf, and releases the saved PF token.
func InstallRollback(cfgPath string) (RollbackReport, error) {
	if err := requireRoot("roll back macOS PF rules"); err != nil {
		return RollbackReport{}, err
	}
	anchor := policy.DefaultMacOSAnchor
	stateDir := policy.DefaultMacOSStateDir
	if cfg, err := policy.ReadMacOSConfig(cfgPath); err == nil {
		anchor = cfg.Anchor
		stateDir = cfg.StateDir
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

	report := RollbackReport{
		Anchor: anchor,
	}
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

// Reload atomically refreshes the PF direct table and updates the anchor if active utun devices changed.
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
		if reenablePF {
			if _, err := ensurePFTokenLocked(cfg, true); err != nil {
				return err
			}
		}
		tuns, err := DetectTUNDevices(cfg)
		if err != nil {
			return err
		}
		attached, err := HasMainAnchor(cfg.Anchor)
		if err != nil {
			return err
		}
		if err := stageAndWritePFFiles(cfg, tuns, !attached, CheckPFFileSyntax); err != nil {
			return err
		}
		if !attached {
			if err := LoadMainPF(cfg.MainPF); err != nil {
				return err
			}
		} else {
			if err := LoadAnchor(cfg.Anchor, cfg.AnchorFile); err != nil {
				return err
			}
		}
		if err := ReplaceTable(cfg.Anchor, firewall.PFDirectTable, cfg.TableFile); err != nil {
			return fmt.Errorf("replace PF table <%s>: %w", firewall.PFDirectTable, err)
		}
		res = policy.ReloadResult{
			Config:         cfgPath,
			Policy:         cfg.Policy,
			DirectNetworks: len(cfg.DirectPrefixes()),
			PFApplied:      true,
			Anchor:         cfg.Anchor,
			TUNDevices:     nonNilStrings(tuns),
		}
		return nil
	})
	return res, err
}

// Uninstall previews or removes the macOS PF guard, restoring /etc/pf.conf.
func Uninstall(cfgPath string, keepConfig, apply bool) (UninstallReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return UninstallReport{}, err
	}
	report := UninstallReport{
		Applied:    apply,
		ConfigPath: cfgPath,
		KeepConfig: keepConfig,
		Anchor:     cfg.Anchor,
		Actions: []string{
			fmt.Sprintf("Flush PF anchor %q and restore %s", cfg.Anchor, appleSystemPFConf),
			fmt.Sprintf("Release saved PF enable token in %s", filepath.Join(cfg.StateDir, tokenFileName)),
			fmt.Sprintf("Remove generated PF files (%s, %s, %s)", cfg.MainPF, cfg.AnchorFile, cfg.TableFile),
		},
	}
	if !keepConfig {
		report.Actions = append(report.Actions, fmt.Sprintf("Remove %s", cfgPath))
	}
	if !apply {
		return report, nil
	}
	if err := requireRoot("uninstall macOS PF guard"); err != nil {
		return UninstallReport{}, err
	}
	err = WithLock(cfg.StateDir, func() error {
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
