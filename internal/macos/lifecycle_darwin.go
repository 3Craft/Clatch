//go:build darwin

package macos

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

const (
	appleSystemPFConf = "/etc/pf.conf"
	tokenFileName     = "pf.token"
	pendingFileName   = "pending-install.json"
	defaultTrialSecs  = 600
)

// PendingInstall records an unconfirmed PF apply guarded by a rollback watchdog.
type PendingInstall struct {
	Nonce          string `json:"nonce"`
	ConfigPath     string `json:"config_path"`
	Anchor         string `json:"anchor"`
	AppliedAt      string `json:"applied_at"`
	RollbackAt     string `json:"rollback_at"`
	TrialSeconds   int    `json:"trial_seconds"`
	WatchdogPID    int    `json:"watchdog_pid,omitempty"`
}

// PlanReport summarizes what `clatch install plan` will do on macOS.
type PlanReport struct {
	Mode           string   `json:"mode"`
	GuardMode      string   `json:"guard_mode"`
	Config         string   `json:"config"`
	Policy         string   `json:"policy"`
	Anchor         string   `json:"anchor"`
	MainPF         string   `json:"main_pf"`
	AnchorFile     string   `json:"anchor_file"`
	TableFile      string   `json:"table_file"`
	StateDir       string   `json:"state_dir"`
	DirectNetworks int      `json:"direct_networks"`
	TUNDevices     []string `json:"tun_devices"`
	SyntaxValid    bool     `json:"syntax_valid"`
	Actions        []string `json:"actions"`
	Warnings       []string `json:"warnings,omitempty"`
}

// ApplyReport summarizes a live `clatch install apply` on macOS.
type ApplyReport struct {
	Mode            string   `json:"mode"`
	GuardMode       string   `json:"guard_mode"`
	Config          string   `json:"config"`
	Policy          string   `json:"policy"`
	Anchor          string   `json:"anchor"`
	DirectNetworks  int      `json:"direct_networks"`
	TUNDevices      []string `json:"tun_devices"`
	PFToken         string   `json:"pf_token,omitempty"`
	TrialSeconds    int      `json:"trial_seconds"`
	RollbackAt      string   `json:"rollback_at,omitempty"`
	WatchdogPID     int      `json:"watchdog_pid,omitempty"`
	ConfirmCommand  string   `json:"confirm_command,omitempty"`
	RollbackCommand string   `json:"rollback_command"`
}

// ConfirmReport summarizes `clatch install confirm`.
type ConfirmReport struct {
	Confirmed   bool   `json:"confirmed"`
	Anchor      string `json:"anchor"`
	WatchdogPID int    `json:"watchdog_pid,omitempty"`
	Message     string `json:"message"`
}

// RollbackReport summarizes `clatch install rollback`.
type RollbackReport struct {
	RolledBack      bool   `json:"rolled_back"`
	Anchor          string `json:"anchor"`
	AnchorFlushed   bool   `json:"anchor_flushed"`
	SystemPFRestore bool   `json:"system_pf_restored"`
	TokenReleased   bool   `json:"token_released"`
	Message         string `json:"message"`
}

// VerifyReport reports live kernel PF enforcement verification results.
type VerifyReport struct {
	Passed             bool     `json:"passed"`
	Mode               string   `json:"mode"`
	GuardMode          string   `json:"guard_mode"`
	Config             string   `json:"config"`
	Anchor             string   `json:"anchor"`
	PFEnabled          bool     `json:"pf_enabled"`
	MainAnchorAttached bool     `json:"main_anchor_attached"`
	AnchorRuleCount    int      `json:"anchor_rule_count"`
	ExpectedNetworks   int      `json:"expected_networks"`
	LiveTableNetworks  int      `json:"live_table_networks"`
	TableMatchesPolicy bool     `json:"table_matches_policy"`
	DetectedTUNDevices []string `json:"detected_tun_devices"`
	AnchorTUNDevices   []string `json:"anchor_tun_devices"`
	TUNMatches         bool     `json:"tun_matches"`
	Issues             []string `json:"issues,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
}

// StatusReport summarizes macOS PF guard state for `clatch status`.
type StatusReport struct {
	Healthy    bool            `json:"healthy"`
	State      string          `json:"state"` // healthy, pending, degraded, inactive
	Mode       string          `json:"mode"`
	GuardMode  string          `json:"guard_mode"`
	Config     string          `json:"config"`
	Policy     string          `json:"policy"`
	Anchor     string          `json:"anchor"`
	Verify     VerifyReport    `json:"verify"`
	Pending    *PendingInstall `json:"pending,omitempty"`
	PFTokenSet bool            `json:"pf_token_set"`
}

// StatsReport summarizes live PF rule counters for `clatch stats`.
type StatsReport struct {
	Mode      string                  `json:"mode"`
	GuardMode string                  `json:"guard_mode"`
	Anchor    string                  `json:"anchor"`
	Counters  map[string]uint64       `json:"counters"`
	Labels    map[string]LabelCounter `json:"labels"`
}

// UninstallReport summarizes `clatch uninstall` dry-run or execution on macOS.
type UninstallReport struct {
	Applied    bool     `json:"applied"`
	ConfigPath string   `json:"config_path"`
	KeepConfig bool     `json:"keep_config"`
	Anchor     string   `json:"anchor"`
	Actions    []string `json:"actions"`
	Warnings   []string `json:"warnings,omitempty"`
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
		Mode:           "macos",
		GuardMode:      "pf-single-layer",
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
	if os.Geteuid() != 0 {
		return ApplyReport{}, fmt.Errorf("root privileges are required to modify macOS PF rules (re-run with sudo)")
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return ApplyReport{}, err
	}
	if trialSeconds < 0 {
		trialSeconds = defaultTrialSecs
	}

	tuns, err := DetectTUNDevices(cfg)
	if err != nil {
		return ApplyReport{}, err
	}

	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return ApplyReport{}, fmt.Errorf("create state dir %s: %w", cfg.StateDir, err)
	}

	tableContent := firewall.RenderPFTable(cfg.DirectPrefixes())
	anchorContent, err := firewall.RenderMacOSPF(cfg, tuns, cfg.TableFile)
	if err != nil {
		return ApplyReport{}, err
	}
	mainContent := firewall.RenderMacOSMainPF(cfg.Anchor, cfg.AnchorFile)

	// Validate syntax against staged files before touching live PF.
	if err := system.WriteAtomic(cfg.TableFile, []byte(tableContent), 0644); err != nil {
		return ApplyReport{}, fmt.Errorf("write PF table %s: %w", cfg.TableFile, err)
	}
	if err := system.WriteAtomic(cfg.AnchorFile, []byte(anchorContent), 0644); err != nil {
		return ApplyReport{}, fmt.Errorf("write PF anchor %s: %w", cfg.AnchorFile, err)
	}
	if err := system.WriteAtomic(cfg.MainPF, []byte(mainContent), 0644); err != nil {
		return ApplyReport{}, fmt.Errorf("write main PF wrapper %s: %w", cfg.MainPF, err)
	}
	if err := CheckPFFileSyntax(cfg.AnchorFile); err != nil {
		return ApplyReport{}, fmt.Errorf("anchor syntax check failed: %w", err)
	}
	if err := CheckPFFileSyntax(cfg.MainPF); err != nil {
		return ApplyReport{}, fmt.Errorf("main PF syntax check failed: %w", err)
	}

	if err := LoadMainPF(cfg.MainPF); err != nil {
		return ApplyReport{}, fmt.Errorf("load main PF wrapper: %w", err)
	}
	if cfg.LogDeniedEnabled() {
		// Best-effort: bring up pflog0 so denied packets are immediately observable.
		_ = EnsurePFLogInterface("pflog0")
	}

	tokenPath := filepath.Join(cfg.StateDir, tokenFileName)
	token := readTrimmedFile(tokenPath)
	if token == "" {
		token, err = EnablePF()
		if err != nil {
			_ = FlushAnchor(cfg.Anchor)
			_ = LoadMainPF(appleSystemPFConf)
			return ApplyReport{}, fmt.Errorf("enable PF: %w", err)
		}
		if token != "" {
			_ = system.WriteAtomic(tokenPath, []byte(token+"\n"), 0600)
		}
	}

	report := ApplyReport{
		Mode:            "macos",
		GuardMode:       "pf-single-layer",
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
		// Cancel any older pending watchdog before arming a new one.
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
		if wErr == nil {
			pending.WatchdogPID = pid
			report.WatchdogPID = pid
		}
		if data, mErr := json.MarshalIndent(pending, "", "  "); mErr == nil {
			_ = system.WriteAtomic(filepath.Join(cfg.StateDir, pendingFileName), append(data, '\n'), 0600)
		}
		report.RollbackAt = pending.RollbackAt
		report.ConfirmCommand = fmt.Sprintf("sudo clatch install confirm --config %s", cfgPath)
	}
	return report, nil
}

// InstallConfirm disarms any active rollback timer and marks the current macOS PF guard as confirmed.
func InstallConfirm(cfgPath string) (ConfirmReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return ConfirmReport{}, err
	}
	pendingPath := filepath.Join(cfg.StateDir, pendingFileName)
	pending, ok := readPendingInstall(cfg.StateDir)
	if !ok {
		return ConfirmReport{
			Confirmed: true,
			Anchor:    cfg.Anchor,
			Message:   "No pending rollback timer found; guard is already confirmed.",
		}, nil
	}
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ConfirmReport{}, err
	}
	if pending.WatchdogPID > 0 {
		_ = syscall.Kill(pending.WatchdogPID, syscall.SIGTERM)
	}
	return ConfirmReport{
		Confirmed:   true,
		Anchor:      cfg.Anchor,
		WatchdogPID: pending.WatchdogPID,
		Message:     "Rollback timer disarmed; macOS PF guard confirmed.",
	}, nil
}

// InstallRollback flushes the Clatch PF anchor, restores /etc/pf.conf, and releases the saved PF token.
func InstallRollback(cfgPath string) (RollbackReport, error) {
	if os.Geteuid() != 0 {
		return RollbackReport{}, fmt.Errorf("root privileges are required to roll back macOS PF rules (re-run with sudo)")
	}
	anchor := policy.DefaultMacOSAnchor
	stateDir := policy.DefaultMacOSStateDir
	if cfg, err := policy.ReadMacOSConfig(cfgPath); err == nil {
		anchor = cfg.Anchor
		stateDir = cfg.StateDir
	}

	cancelExistingWatchdog(stateDir)
	_ = os.Remove(filepath.Join(stateDir, pendingFileName))

	report := RollbackReport{
		Anchor: anchor,
	}
	if err := FlushAnchor(anchor); err == nil {
		report.AnchorFlushed = true
	}
	if err := LoadMainPF(appleSystemPFConf); err == nil {
		report.SystemPFRestore = true
	}
	tokenPath := filepath.Join(stateDir, tokenFileName)
	if token := readTrimmedFile(tokenPath); token != "" {
		if err := DisablePFToken(token); err == nil {
			report.TokenReleased = true
		}
		_ = os.Remove(tokenPath)
	}
	report.RolledBack = report.AnchorFlushed && report.SystemPFRestore
	if report.RolledBack {
		report.Message = "Clatch PF anchor flushed and /etc/pf.conf restored."
		return report, nil
	}
	report.Message = "Partial rollback completed; inspect `pfctl -s info` and `pfctl -sr`."
	return report, fmt.Errorf("rollback did not complete cleanly")
}

// RunWatchdog sleeps for trialSeconds and rolls back if pending-install.json still holds matching nonce.
func RunWatchdog(cfgPath, nonce string, trialSeconds int) error {
	if trialSeconds <= 0 {
		return nil
	}
	time.Sleep(time.Duration(trialSeconds) * time.Second)
	stateDir := policy.DefaultMacOSStateDir
	if cfg, err := policy.ReadMacOSConfig(cfgPath); err == nil {
		stateDir = cfg.StateDir
	}
	pending, ok := readPendingInstall(stateDir)
	if !ok || pending.Nonce != nonce {
		return nil
	}
	_, err := InstallRollback(cfgPath)
	return err
}

// Reload atomically refreshes the PF direct table and updates the anchor if active utun devices changed.
func Reload(cfgPath string) (policy.ReloadResult, error) {
	if os.Geteuid() != 0 {
		return policy.ReloadResult{}, fmt.Errorf("root privileges are required to reload macOS PF guard (re-run with sudo)")
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	tuns, err := DetectTUNDevices(cfg)
	if err != nil {
		return policy.ReloadResult{}, err
	}

	tableContent := firewall.RenderPFTable(cfg.DirectPrefixes())
	if err := system.WriteAtomic(cfg.TableFile, []byte(tableContent), 0644); err != nil {
		return policy.ReloadResult{}, fmt.Errorf("write PF table %s: %w", cfg.TableFile, err)
	}

	anchorContent, err := firewall.RenderMacOSPF(cfg, tuns, cfg.TableFile)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	if err := system.WriteAtomic(cfg.AnchorFile, []byte(anchorContent), 0644); err != nil {
		return policy.ReloadResult{}, fmt.Errorf("write PF anchor %s: %w", cfg.AnchorFile, err)
	}
	if err := CheckPFFileSyntax(cfg.AnchorFile); err != nil {
		return policy.ReloadResult{}, fmt.Errorf("PF anchor syntax check failed: %w", err)
	}

	// Ensure main anchor is attached; if not, reload main wrapper too.
	attached, err := HasMainAnchor(cfg.Anchor)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	if !attached {
		mainContent := firewall.RenderMacOSMainPF(cfg.Anchor, cfg.AnchorFile)
		if err := system.WriteAtomic(cfg.MainPF, []byte(mainContent), 0644); err != nil {
			return policy.ReloadResult{}, err
		}
		if err := LoadMainPF(cfg.MainPF); err != nil {
			return policy.ReloadResult{}, err
		}
	} else {
		if err := LoadAnchor(cfg.Anchor, cfg.AnchorFile); err != nil {
			return policy.ReloadResult{}, err
		}
	}

	// Atomically replace table contents in the live anchor.
	if err := ReplaceTable(cfg.Anchor, firewall.PFDirectTable, cfg.TableFile); err != nil {
		return policy.ReloadResult{}, fmt.Errorf("replace PF table <%s>: %w", firewall.PFDirectTable, err)
	}

	return policy.ReloadResult{
		Config:         cfgPath,
		Policy:         cfg.Policy,
		DirectNetworks: len(cfg.DirectPrefixes()),
		PFApplied:      true,
		Anchor:         cfg.Anchor,
		TUNDevices:     nonNilStrings(tuns),
	}, nil
}

// Verify checks live PF status, anchor attachment, table parity, and TUN alignment.
func Verify(cfgPath string) (VerifyReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return VerifyReport{}, err
	}
	report := VerifyReport{
		Mode:             "macos",
		GuardMode:        "pf-single-layer",
		Config:           cfgPath,
		Anchor:           cfg.Anchor,
		ExpectedNetworks: len(cfg.DirectPrefixes()),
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

	attached, err := HasMainAnchor(cfg.Anchor)
	if err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to inspect main PF ruleset: %v", err))
	} else {
		report.MainAnchorAttached = attached
		if !attached {
			report.Issues = append(report.Issues, fmt.Sprintf("anchor %q is not attached in main PF ruleset", cfg.Anchor))
		}
	}

	rules, err := ShowAnchorRules(cfg.Anchor)
	if err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to read anchor %q rules: %v", cfg.Anchor, err))
	} else {
		report.AnchorRuleCount = len(rules)
		if len(rules) == 0 {
			report.Issues = append(report.Issues, fmt.Sprintf("anchor %q has no active rules", cfg.Anchor))
		}
		report.AnchorTUNDevices = extractAnchorTUNs(rules)
	}

	livePrefixes, err := ShowTable(cfg.Anchor, firewall.PFDirectTable)
	if err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to read live PF table <%s>: %v", firewall.PFDirectTable, err))
	} else {
		report.LiveTableNetworks = len(livePrefixes)
		expected := cfg.DirectPrefixes()
		report.TableMatchesPolicy = prefixSlicesEqual(expected, livePrefixes)
		if !report.TableMatchesPolicy {
			report.Issues = append(report.Issues,
				fmt.Sprintf("live PF table <%s> (%d entries) differs from policy.json (%d entries); run `sudo clatch reload`",
					firewall.PFDirectTable, len(livePrefixes), len(expected)))
		}
	}

	report.TUNMatches = slices.Equal(report.DetectedTUNDevices, report.AnchorTUNDevices)
	if !report.TUNMatches {
		report.Issues = append(report.Issues,
			fmt.Sprintf("active proxy utun %v differs from PF anchor utun %v; run `sudo clatch reload`",
				report.DetectedTUNDevices, report.AnchorTUNDevices))
	}
	if len(report.DetectedTUNDevices) == 0 {
		report.Warnings = append(report.Warnings,
			"No active proxy utun detected; non-direct traffic is currently blocked (fail-closed).")
	}

	report.Passed = len(report.Issues) == 0
	return report, nil
}

// Status combines Verify with pending rollback and PF token state.
func Status(cfgPath string) (StatusReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return StatusReport{}, err
	}
	verify, err := Verify(cfgPath)
	if err != nil {
		return StatusReport{}, err
	}
	pending, hasPending := readPendingInstall(cfg.StateDir)
	tokenSet := readTrimmedFile(filepath.Join(cfg.StateDir, tokenFileName)) != ""

	state := "healthy"
	switch {
	case !verify.PFEnabled && !verify.MainAnchorAttached:
		state = "inactive"
	case !verify.Passed:
		state = "degraded"
	case hasPending:
		state = "pending"
	}

	report := StatusReport{
		Healthy:    verify.Passed && !hasPending,
		State:      state,
		Mode:       "macos",
		GuardMode:  "pf-single-layer",
		Config:     cfgPath,
		Policy:     cfg.Policy,
		Anchor:     cfg.Anchor,
		Verify:     verify,
		PFTokenSet: tokenSet,
	}
	if hasPending {
		report.Pending = &pending
	}
	return report, nil
}

// Stats queries per-label PF counters for the Clatch anchor.
func Stats(cfgPath string) (StatsReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return StatsReport{}, err
	}
	labels, err := ShowLabelStats(cfg.Anchor)
	if err != nil {
		return StatsReport{}, err
	}
	counters := make(map[string]uint64, len(labels))
	for name, c := range labels {
		counters[name] = c.Packets
	}
	return StatsReport{
		Mode:      "macos",
		GuardMode: "pf-single-layer",
		Anchor:    cfg.Anchor,
		Counters:  counters,
		Labels:    labels,
	}, nil
}

// ExplainLive checks addr against the live PF <clatch_direct4> table and LAN config.
func ExplainLive(addr netip.Addr, cfg policy.MacOSConfig) (policy.Verdict, error) {
	livePrefixes, err := ShowTable(cfg.Anchor, firewall.PFDirectTable)
	if err != nil {
		return policy.Verdict{}, err
	}
	liveEntries := policy.BuildDirectAndLANEntries(livePrefixes, cfg.LANPrefixes(), cfg.AllowLANEnabled())
	return policy.Explain(addr, liveEntries), nil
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
	if os.Geteuid() != 0 {
		return UninstallReport{}, fmt.Errorf("root privileges are required to uninstall macOS PF guard (re-run with sudo)")
	}
	_, _ = InstallRollback(cfgPath)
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
	return report, nil
}

func extractAnchorTUNs(rules []string) []string {
	var tuns []string
	seen := map[string]bool{}
	for _, rule := range rules {
		if !strings.Contains(rule, `label "allow_tun"`) {
			continue
		}
		fields := strings.Fields(rule)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "on" && strings.HasPrefix(fields[i+1], "utun") {
				dev := strings.TrimSuffix(fields[i+1], ",")
				if !seen[dev] {
					seen[dev] = true
					tuns = append(tuns, dev)
				}
			}
		}
	}
	slices.Sort(tuns)
	return nonNilStrings(tuns)
}

func prefixSlicesEqual(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Masked() != b[i].Masked() {
			return false
		}
	}
	return true
}

func startRollbackWatchdog(cfgPath, nonce string, trialSeconds int) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(exe, "install", "_watchdog",
		"--config", cfgPath,
		"--nonce", nonce,
		"--trial", fmt.Sprintf("%d", trialSeconds))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

func cancelExistingWatchdog(stateDir string) {
	if pending, ok := readPendingInstall(stateDir); ok && pending.WatchdogPID > 0 {
		_ = syscall.Kill(pending.WatchdogPID, syscall.SIGTERM)
	}
}

func readPendingInstall(stateDir string) (PendingInstall, bool) {
	data, err := os.ReadFile(filepath.Join(stateDir, pendingFileName))
	if err != nil {
		return PendingInstall{}, false
	}
	var p PendingInstall
	if err := json.Unmarshal(data, &p); err != nil {
		return PendingInstall{}, false
	}
	return p, true
}

func readTrimmedFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func randomNonce() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
