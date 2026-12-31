//go:build darwin

package deploy

import (
	"fmt"
	"os"
	"strings"

	"clatch-gateway/internal/macos"
	"clatch-gateway/internal/policy"
)

func withUpgradeLock(action func() error) error {
	if os.Geteuid() != 0 {
		return action()
	}
	return macos.WithLock(policy.DefaultMacOSStateDir, action)
}

func defaultUpgradeBackupDir(_ string) string     { return defaultTempUpgradeBackupDir() }
func detectInstalledSystemBinary() (string, bool) { return "", false }

func preUpgradeGuardCheck(opts UpgradeOptions) (string, bool, error) {
	cfgPath, _, exists := policy.ResolveConfigPath(opts.ConfigPath, opts.ConfigExplicit)
	if !exists {
		if opts.ConfigExplicit {
			return "", false, fmt.Errorf("explicit gateway config not found at %s: %w", opts.ConfigPath, os.ErrNotExist)
		}
		return "", false, nil
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		if opts.ConfigExplicit {
			return cfgPath, true, fmt.Errorf("cannot upgrade without a valid macOS config at %s: %w", cfgPath, err)
		}
		return "", false, nil
	}
	if opts.SkipVerify || os.Geteuid() != 0 {
		return cfgPath, true, nil
	}
	report, err := macos.Verify(cfgPath)
	if err != nil {
		return cfgPath, true, fmt.Errorf("refusing to upgrade while macOS guard verification fails: %w", err)
	}
	if !report.Passed {
		// The app installs its pinned local CLI before the first trial or
		// after rollback. A saved configuration need not be a live guard.
		if canCheckInactive(opts, cfgPath, report) {
			if err := macos.CheckInactiveInstallation(cfgPath, cfg); err != nil {
				return cfgPath, true, fmt.Errorf("cannot verify inactive installation: %w", err)
			}
			return cfgPath, false, nil
		}
		return cfgPath, true, fmt.Errorf("refusing to upgrade while macOS guard verification fails (%s)", strings.Join(report.Issues, "; "))
	}
	return cfgPath, true, nil
}

func canCheckInactive(opts UpgradeOptions, path string, report macos.VerifyReport) bool {
	return opts.FromFile != "" && opts.TargetPath == "/usr/local/bin/clatch" &&
		opts.ConfigExplicit && path == policy.DefaultConfigPath &&
		report.MainAnchorChecked && !report.MainAnchorAttached && report.AnchorRuleCount == 0
}
