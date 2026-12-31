//go:build darwin

package macos

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/identity"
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

// A watch tick or CLI command may have read the old identity just before
// waiting for a migration. Never publish a stale PF wrapper after it commits.
func readLockedConfig(path string, before policy.MacOSConfig) (policy.MacOSConfig, error) {
	current, err := policy.ReadMacOSConfig(path)
	if err != nil {
		return current, err
	}
	if before.Anchor != current.Anchor || before.StateDir != current.StateDir {
		return current, errors.New("macOS guard identity changed while waiting for the state lock; retry with the current configuration")
	}
	return current, nil
}

func requireRoot(action string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges are required to %s (re-run with sudo): %w", action, os.ErrPermission)
	}
	return nil
}

// Bind a preview to the effective rules (including every direct prefix and
// tunnel) and the resolved configuration, including all output paths.
func planSHA256(cfg policy.MacOSConfig, inlineRules string) (string, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(append(raw, inlineRules...))), nil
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
	digest, err := planSHA256(cfg, inlineRules)
	if err != nil {
		return PlanReport{}, err
	}
	report := PlanReport{
		PlanSHA256: digest,
		Mode:       ModeName, GuardMode: GuardModeName, Config: cfgPath, Policy: cfg.Policy,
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
	// Include small lists in the same snapshot as the digest. Large GeoIP
	// plans remain count-only and can be inspected in the direct list.
	if count <= 16 {
		report.DirectCIDRs = policy.Strings(cfg.DirectPrefixes())
	}
	if len(tuns) == 0 {
		report.Warnings = append(report.Warnings, "No active Mihomo/proxy utun matched tun.match_cidrs; applying now will fail-closed to approved direct CIDRs and LAN only until `clatch reload` is run after starting TUN.")
	}
	return report, nil
}

// Check under the PF lock, after authorization. A second session may have
// paused, installed or confirmed the guard while a prompt was on screen.
func requireInactiveGuard(cfgPath string, cfg policy.MacOSConfig, attached func(string) (bool, error)) error {
	if _, ok, err := pendingForRollback(cfg.StateDir); err != nil {
		return err
	} else if ok {
		return errors.New("a pending PF installation already exists")
	}
	if _, err := os.Lstat(filepath.Join(cfg.StateDir, tokenFileName)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot confirm absence of an existing PF token")
	}
	lease, err := pause.Inspect(pause.LocationsFor(policy.ModeMacOS, cfgPath, cfg.StateDir), time.Now())
	if err != nil {
		return err
	}
	if lease.Active || lease.Expired {
		return pause.ErrPaused
	}
	active, err := attached(cfg.Anchor)
	if err != nil {
		return err
	}
	if active {
		return errors.New("PF guard already attached")
	}
	return nil
}

// CheckInactiveInstallation runs under the PF lock. A failed verification
// alone never proves the guard is off. Check for residual rules, a watch job,
// a token, a pause or a trial before replacing components or the direct list.
func CheckInactiveInstallation(path string, cfg policy.MacOSConfig) error {
	if cfg.StateDir != policy.DefaultMacOSStateDir {
		return errors.New("non-default guard lock")
	}
	if err := requireInactiveGuard(path, cfg, HasMainAnchor); err != nil {
		return err
	}
	rules, err := ShowAnchorRules(cfg.Anchor)
	if err != nil || len(rules) != 0 {
		return errors.New("cannot confirm an empty PF anchor")
	}
	watch := (Driver{}).WatchServiceStatus(context.Background(), policy.LoadedConfig{Path: path, MacOS: &cfg})
	if watch != "absent" {
		return fmt.Errorf("watch service is %s", watch)
	}
	return nil
}

// A selection has at most 128 hosts, including up to 16 domains with eight
// answers each. Never interpret a selected address as a CIDR or a DNS name.
func ValidateTrialServers(ips []string) error {
	if len(ips) == 0 || len(ips) > 128+16*7 {
		return errors.New("invalid trial server count")
	}
	for _, raw := range ips {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || policy.FakeIPPool.Contains(ip) || ip.String() != raw {
			return errors.New("expected a real server IPv4 address")
		}
	}
	return nil
}

// TrialChanges describe the reviewed edits to an inactive policy.
type TrialChanges struct {
	Reset                  bool
	ServerIPs              []string
	GeoIPPath, GeoIPSHA256 string
}

func (c TrialChanges) Editing() bool {
	return c.Reset || len(c.ServerIPs) > 0 || c.GeoIPPath != "" || c.GeoIPSHA256 != ""
}

func (c TrialChanges) Validate(requireInactive bool, expected string, trial int) error {
	if !c.Editing() {
		return nil
	}
	if !requireInactive || expected == "" || trial <= 0 {
		return errors.New("trial changes require --require-inactive, --expect-plan and a positive trial")
	}
	return c.validateInput()
}

func (c TrialChanges) validateInput() error {
	if c.Reset && len(c.ServerIPs) == 0 {
		return errors.New("reconfiguration requires at least one proxy server")
	}
	if c.GeoIPPath != "" || c.GeoIPSHA256 != "" {
		if err := policy.ValidateTrialCN(c.GeoIPPath, c.GeoIPSHA256); err != nil {
			return err
		}
	}
	if len(c.ServerIPs) > 0 {
		return ValidateTrialServers(c.ServerIPs)
	}
	return nil
}

// Check the saved plan under the same locks as the edit. The guard
// configuration and tunnel selector stay intact.
func prepareTrialLocked(cfg *policy.MacOSConfig, tuns []string, expected string, changes TrialChanges) (*TrialBackup, error) {
	rules, err := firewall.RenderMacOSPF(*cfg, tuns, "")
	if err != nil {
		return nil, err
	}
	digest, err := planSHA256(*cfg, rules)
	if err != nil {
		return nil, err
	}
	if digest != expected {
		return nil, errors.New("PF installation plan changed; preview again")
	}
	if !changes.Editing() {
		return nil, nil
	}
	if err := changes.validateInput(); err != nil {
		return nil, err
	}
	if len(tuns) == 0 {
		return nil, errors.New("no matching proxy tunnel for the saved configuration")
	}
	if changes.Reset {
		return replaceTrialPolicy(cfg, changes)
	}
	if changes.GeoIPPath != "" {
		err = policy.ImportTrialCNLocked(cfg.Policy, changes.GeoIPPath, changes.GeoIPSHA256, changes.ServerIPs)
	} else {
		err = policy.AddTrialServersLocked(cfg.Policy, changes.ServerIPs)
	}
	if err != nil {
		return nil, err
	}
	return nil, cfg.Validate()
}

func InstallApply(cfgPath string, trialSeconds int, requireInactive bool, expectedPlan string, changes TrialChanges) (ApplyReport, error) {
	if err := requireRoot("modify macOS PF rules"); err != nil {
		return ApplyReport{}, err
	}
	initial, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return ApplyReport{}, err
	}
	if err := changes.Validate(requireInactive, expectedPlan, trialSeconds); err != nil {
		return ApplyReport{}, err
	}
	if trialSeconds < 0 {
		trialSeconds = defaultTrialSecs
	}
	var report ApplyReport
	apply := func() (resultErr error) {
		cfg, err := readLockedConfig(cfgPath, initial)
		if err != nil {
			return err
		}
		if cfg.Policy != initial.Policy {
			return errors.New("policy path changed; preview again")
		}
		if changes.Reset {
			if err := CheckInactiveInstallation(cfgPath, cfg); err != nil {
				return err
			}
		} else if requireInactive {
			if err := requireInactiveGuard(cfgPath, cfg, HasMainAnchor); err != nil {
				return err
			}
		}
		tuns, err := DetectTUNDevices(cfg)
		if err != nil {
			return err
		}
		var backup *TrialBackup
		if expectedPlan != "" {
			backup, err = prepareTrialLocked(&cfg, tuns, expectedPlan, changes)
			if err != nil {
				return err
			}
		}
		if backup != nil {
			defer func() {
				if resultErr != nil {
					resultErr = errors.Join(resultErr, backup.restore(cfg.StateDir))
				}
			}()
		}
		clearPauseLocked(cfgPath, cfg.StateDir)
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
			pending := PendingInstall{Backup: backup,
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
	}
	if changes.Editing() {
		// Match the policy -> PF lock order used by whitelist writers.
		err = system.WithLock(initial.Policy+".lock", func() error { return WithLock(initial.StateDir, apply) })
	} else {
		err = WithLock(initial.StateDir, apply)
	}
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

func checkTrial(pending PendingInstall, present bool, until string, confirm bool) error {
	if until == "" {
		return nil // Unrestricted CLI operations retain their original behavior.
	}
	deadline, err := time.Parse(time.RFC3339, until)
	if !present || err != nil || pending.RollbackAt != until {
		return errors.New("pending PF trial changed or ended")
	}
	if confirm && !deadline.After(time.Now()) {
		return errors.New("pending PF trial expired")
	}
	return nil
}

func InstallConfirm(cfgPath, pendingUntil string) (ConfirmReport, error) {
	if err := requireRoot("confirm macOS PF guard installation"); err != nil {
		return ConfirmReport{}, err
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return ConfirmReport{}, err
	}
	var report ConfirmReport
	err = WithLock(cfg.StateDir, func() error {
		cfg, err := readLockedConfig(cfgPath, cfg)
		if err != nil {
			return err
		}
		pending, ok, err := pendingForRollback(cfg.StateDir)
		if err != nil {
			return err
		}
		if err := checkTrial(pending, ok, pendingUntil, true); err != nil {
			return err
		}
		if !ok {
			report = ConfirmReport{Confirmed: true, Anchor: cfg.Anchor, Message: "No pending rollback timer found; guard is already confirmed."}
			return nil
		}
		if pending.Anchor != cfg.Anchor || pending.ConfigPath != cfgPath {
			return errors.New("pending installation belongs to a different configuration or PF anchor")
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

func InstallRollback(cfgPath, pendingUntil string) (RollbackReport, error) {
	if err := requireRoot("roll back macOS PF rules"); err != nil {
		return RollbackReport{}, err
	}
	cfg, cfgErr := policy.ReadMacOSConfig(cfgPath)
	stateDir := policy.DefaultMacOSStateDir
	if cfgErr == nil {
		stateDir = cfg.StateDir
	}
	var report RollbackReport
	err := withRollbackLocks(stateDir, func() error {
		anchor := cfg.Anchor
		pending, ok, err := pendingForRollback(stateDir)
		if err != nil {
			return err
		}
		if err := checkTrial(pending, ok, pendingUntil, false); err != nil {
			return err
		}
		if ok {
			if pending.ConfigPath != cfgPath {
				return errors.New("pending installation belongs to a different configuration")
			}
			anchor = pending.Anchor
		} else if cfgErr != nil {
			return fmt.Errorf("cannot identify the installed PF anchor for rollback: %w", cfgErr)
		} else if _, err := readLockedConfig(cfgPath, cfg); err != nil {
			return err
		}
		if err := stopManagedWatches(anchor, cfgPath); err != nil {
			return fmt.Errorf("stop watch before rollback: %w", err)
		}
		var rErr error
		report, rErr = installRollbackLocked(anchor, stateDir)
		if rErr == nil && ok {
			rErr = pending.Backup.restore(stateDir)
		}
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
	return reloadConfigContext(context.Background(), cfgPath, cfg, reenablePF)
}

func reloadConfigContext(ctx context.Context, cfgPath string, cfg policy.MacOSConfig, reenablePF bool) (policy.ReloadResult, error) {
	var res policy.ReloadResult
	if err := ctx.Err(); err != nil {
		return res, err
	}
	err := WithLock(cfg.StateDir, func() error {
		// A watch process can receive SIGTERM during bootout while blocked
		// on the migration's state lock, even when the anchor stays the same.
		if err := ctx.Err(); err != nil {
			return err
		}
		// A pause can start after watch's initial inspection, during PF
		// verification. Check again under the same lock used by Pause.
		lease, err := pause.Inspect(pause.LocationsFor(policy.ModeMacOS, cfgPath, cfg.StateDir), time.Now())
		if err == nil && lease.Active {
			return pause.ActiveError(lease)
		}
		current, err := readLockedConfig(cfgPath, cfg)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		res, err = reloadConfigLocked(cfgPath, current, reenablePF)
		return err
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
		cfg, err := readLockedConfig(cfgPath, cfg)
		if err != nil {
			return err
		}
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
		cfg, err := readLockedConfig(cfgPath, cfg)
		if err != nil {
			return err
		}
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

func launchDaemonPlistPath(label string) string {
	if label == "" {
		label = identity.Watch
	}
	return filepath.Join(launchDaemonDir, label+".plist")
}

func Uninstall(cfgPath string, keepConfig, apply bool) (engine.UninstallReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return engine.UninstallReport{}, err
	}
	actions := make([]string, 0, 5)
	for _, j := range watchJobs(cfg.Anchor, cfgPath) {
		ours, err := j.ownsPlist()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return engine.UninstallReport{}, err
		}
		if ours {
			actions = append(actions, fmt.Sprintf("Unload and remove managed LaunchDaemon %s", j.path))
		} else {
			actions = append(actions, fmt.Sprintf("Preserve externally managed LaunchDaemon %s", j.path))
		}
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
		cfg, err := readLockedConfig(cfgPath, cfg)
		if err != nil {
			return err
		}
		// Unload LaunchDaemon before flushing PF so `clatch watch` cannot auto-heal the anchor back in.
		if err := stopManagedWatches(cfg.Anchor, cfgPath); err != nil {
			return err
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
