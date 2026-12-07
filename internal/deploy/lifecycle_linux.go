//go:build linux

package deploy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

const v2rayADefaultEnvPath = "/etc/default/v2raya"

// UninstallOptions controls `clatch uninstall` behavior.
type UninstallOptions struct {
	ConfigPath    string
	KeepConfig    bool
	Apply         bool
	StopCaptureFn func() (*pause.SavedCapture, error)
}

// UninstallResult summarizes what `clatch uninstall` will remove or has removed.
type UninstallResult struct {
	Applied    bool     `json:"applied"`
	ConfigPath string   `json:"config_path"`
	KeepConfig bool     `json:"keep_config"`
	Actions    []string `json:"actions"`
	Warnings   []string `json:"warnings,omitempty"`
}

type uninstallPlan struct {
	cfg            policy.Config
	cfgErr         error
	serviceUnit    string
	dropIns        []string
	rollbackTimers []string
	clatchFiles    []string
	configFiles    []string
	hasIfupPreUp   bool
	hasV2RayAHook  bool
	actions        []string
}

func scanUninstallPlan(opts UninstallOptions) uninstallPlan {
	var p uninstallPlan
	p.cfg, p.cfgErr = policy.ReadConfig(opts.ConfigPath)
	if p.cfgErr == nil {
		if p.cfg.Proxy != nil {
			p.serviceUnit = p.cfg.Proxy.Service
		} else {
			p.serviceUnit = strings.TrimSuffix(p.cfg.NativeService, ".service") + ".service"
		}
	}

	dropInUnits := []string{"networking.service", "systemd-networkd.service", "nftables.service"}
	if p.cfgErr == nil && p.cfg.Interface != "" {
		netUnit := strings.ReplaceAll(p.cfg.Interface, "-", `\x2d`)
		dropInUnits = append(dropInUnits, "ifup@"+netUnit+".service")
	}
	if p.serviceUnit != "" {
		dropInUnits = append(dropInUnits, p.serviceUnit)
	}
	for _, u := range dropInUnits {
		path := installDropIn(u)
		if _, err := os.Lstat(path); err == nil {
			p.dropIns = append(p.dropIns, path)
		}
	}

	if timers, err := filepath.Glob("/etc/systemd/system/clatch-install-rollback-*.timer"); err == nil {
		p.rollbackTimers = timers
	}

	candidates := []string{
		filepath.Join("/etc/systemd/system", GuardUnit),
		defaultSysctl,
		retainedSysctl,
		hookPath,
		"/usr/local/sbin/gateway-whitelist",
		binaryPath,
	}
	for _, path := range candidates {
		if _, err := os.Lstat(path); err == nil {
			p.clatchFiles = append(p.clatchFiles, path)
		}
	}
	for _, wrap := range []string{"/usr/local/bin/ping", "/usr/local/bin/traceroute"} {
		if data, err := os.ReadFile(wrap); err == nil && bytes.Contains(data, []byte(binaryPath+" diagnostic ")) {
			p.clatchFiles = append(p.clatchFiles, wrap)
		}
	}

	if !opts.KeepConfig {
		policyDir := policy.DefaultConfigDir
		if p.cfgErr == nil && p.cfg.ApprovedPolicy != "" {
			policyDir = filepath.Dir(p.cfg.ApprovedPolicy)
		}
		for _, path := range []string{
			opts.ConfigPath,
			defaultPolicy,
			defaultSource,
			defaultRules,
			installState,
			nativePinsRecord,
			policy.DefaultConfigDir + "/clatch-nft.sha256",
			filepath.Join(policyDir, "clatch-policy-pending.json"),
			filepath.Join(policyDir, "pending-native-tun-generation.json"),
		} {
			if _, err := os.Lstat(path); err == nil {
				p.configFiles = append(p.configFiles, path)
			}
		}
	}

	if raw, err := os.ReadFile(interfacesPath); err == nil {
		if _, changed := stripClatchPreUpLines(string(raw)); changed {
			p.hasIfupPreUp = true
		}
	}
	if raw, err := os.ReadFile(v2rayADefaultEnvPath); err == nil {
		if _, changed := stripV2RayAHookLines(string(raw), hookPath); changed {
			p.hasV2RayAHook = true
		}
	}

	if p.cfgErr == nil {
		p.actions = append(p.actions,
			fmt.Sprintf("detach pinned TCX egress link on %s (%s)", p.cfg.Interface, p.cfg.Pins),
			fmt.Sprintf("delete nftables table inet %s", firewall.TableName),
		)
	}
	for _, timer := range p.rollbackTimers {
		p.actions = append(p.actions, "disarm and remove "+filepath.Base(timer))
	}
	if len(p.dropIns) > 0 {
		p.actions = append(p.actions, fmt.Sprintf("remove %d systemd drop-in file(s)", len(p.dropIns)))
	}
	if p.hasIfupPreUp {
		p.actions = append(p.actions, "remove Clatch pre-up hook from "+interfacesPath)
	}
	if p.hasV2RayAHook {
		p.actions = append(p.actions, "remove V2RAYA_TRANSPARENT_HOOK from "+v2rayADefaultEnvPath)
	}
	for _, f := range p.clatchFiles {
		p.actions = append(p.actions, "remove "+f)
	}
	for _, f := range p.configFiles {
		p.actions = append(p.actions, "remove "+f)
	}
	return p
}

// Uninstall previews or removes a Clatch gateway installation cleanly.
func Uninstall(opts UninstallOptions) (UninstallResult, error) {
	if os.Geteuid() != 0 {
		return UninstallResult{}, fmt.Errorf("uninstall requires root: %w", os.ErrPermission)
	}
	if opts.ConfigPath == "" {
		opts.ConfigPath = configPath
	}
	res := UninstallResult{
		Applied:    opts.Apply,
		ConfigPath: opts.ConfigPath,
		KeepConfig: opts.KeepConfig,
	}

	if !opts.Apply {
		plan := scanUninstallPlan(opts)
		res.Actions = plan.actions
		if len(res.Actions) == 0 {
			res.Warnings = append(res.Warnings, "no Clatch installation artifacts were found")
		}
		return res, nil
	}

	err := system.WithLock(installLock, func() error {
		plan := scanUninstallPlan(opts)
		res.Actions = plan.actions
		if len(res.Actions) == 0 {
			res.Warnings = append(res.Warnings, "no Clatch installation artifacts were found")
			return nil
		}

		// Disarm any pending install rollback timers first so they cannot fire mid-uninstall.
		for _, timerPath := range plan.rollbackTimers {
			unitName := strings.TrimSuffix(filepath.Base(timerPath), ".timer")
			if _, err := system.Command("", "systemctl", "disable", "--now", unitName+".timer"); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("disable %s.timer: %v", unitName, err))
			}
			for _, suffix := range []string{".timer", ".service"} {
				p := filepath.Join("/etc/systemd/system", unitName+suffix)
				if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
					res.Warnings = append(res.Warnings, fmt.Sprintf("remove %s: %v", p, err))
				}
			}
		}

		proxyWasActive := false
		if plan.serviceUnit != "" {
			if active, err := unitActive(plan.serviceUnit); err == nil && active {
				proxyWasActive = true
				_, _ = system.Command("", "systemctl", "stop", plan.serviceUnit)
			}
		}

		// Stop any Clatch-managed TPROXY/managed-tun capture outside gateway.WithLock so ip rules,
		// routes, and state files are removed even if the proxy unit was already stopped.
		if opts.StopCaptureFn != nil {
			if sc, scErr := opts.StopCaptureFn(); scErr != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("stop active capture: %v", scErr))
			} else if sc != nil {
				res.Actions = append(res.Actions, fmt.Sprintf("stopped %s capture", sc.Kind))
			}
		}

		for _, p := range plan.dropIns {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				res.Warnings = append(res.Warnings, fmt.Sprintf("remove %s: %v", p, err))
			}
		}
		// Reload systemd before stopping GuardUnit so units that previously had
		// Requires=clatch-guard.service (ifup@*, networking, systemd-networkd,
		// nftables) are not cascade-stopped, which would drop the host NIC / SSH.
		if len(plan.dropIns) > 0 {
			if _, err := system.Command("", "systemctl", "daemon-reload"); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("daemon-reload before stopping %s: %v", GuardUnit, err))
			}
		}
		_, _ = system.Command("", "systemctl", "disable", "--now", GuardUnit)

		if plan.hasIfupPreUp {
			if err := rewriteFileAtomic(interfacesPath, stripClatchPreUpLines); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("update %s: %v", interfacesPath, err))
			}
		}
		if plan.hasV2RayAHook {
			if err := rewriteFileAtomic(v2rayADefaultEnvPath, func(s string) (string, bool) { return stripV2RayAHookLines(s, hookPath) }); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("update %s: %v", v2rayADefaultEnvPath, err))
			}
		}

		if err := gateway.WithLock(func() error {
			clearDeployPause(opts.ConfigPath)
			if plan.cfgErr == nil {
				if plan.cfg.NativeTUN {
					if pins, pErr := nativePinPaths(); pErr == nil {
						for _, oldPin := range pins {
							if oldPin == plan.cfg.Pins {
								continue
							}
							if _, sErr := os.Lstat(oldPin); sErr == nil {
								_, _ = guard.Prune(plan.cfg.Interface, plan.cfg.Pins, oldPin)
							}
						}
					}
				}
				if _, err := os.Lstat(filepath.Join(plan.cfg.Pins, "link")); err == nil {
					if err := guard.Detach(plan.cfg.Interface, plan.cfg.Pins); err != nil {
						res.Warnings = append(res.Warnings, fmt.Sprintf("detach TCX: %v", err))
					}
				}
			}
			for _, tbl := range firewall.AllManagedTableNames() {
				_ = firewall.DeleteTable(tbl)
			}
			return nil
		}); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("acquire gateway lock during uninstall: %v", err))
		}

		for _, f := range plan.clatchFiles {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				res.Warnings = append(res.Warnings, fmt.Sprintf("remove %s: %v", f, err))
			}
		}
		for _, f := range plan.configFiles {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				res.Warnings = append(res.Warnings, fmt.Sprintf("remove %s: %v", f, err))
			}
		}
		_, _ = system.Command("", "systemctl", "daemon-reload")
		if proxyWasActive && plan.serviceUnit != "" {
			if _, err := system.Command("", "systemctl", "start", plan.serviceUnit); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("restart %s: %v", plan.serviceUnit, err))
			}
		}
		return nil
	})
	return res, err
}

func rewriteFileAtomic(path string, transform func(string) (string, bool)) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	updated, changed := transform(string(raw))
	if !changed {
		return nil
	}
	return system.WriteAtomic(path, []byte(updated), info.Mode().Perm())
}
