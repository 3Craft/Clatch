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

func defaultUpgradeBackupDir(_ string) string {
	return defaultTempUpgradeBackupDir()
}

func detectInstalledSystemBinary() (string, bool) {
	return "", false
}

func preUpgradeGuardCheck(opts UpgradeOptions) (cfgPath string, hasGuard bool, err error) {
	cfgPath = opts.ConfigPath
	if !opts.ConfigExplicit || cfgPath == "" {
		if _, statErr := os.Stat(policy.DefaultConfigPath); statErr != nil {
			return "", false, nil
		}
		cfgPath = policy.DefaultConfigPath
	} else if _, statErr := os.Stat(cfgPath); statErr != nil {
		return "", false, fmt.Errorf("explicit gateway config not found at %s: %w", cfgPath, os.ErrNotExist)
	}
	if _, readErr := policy.ReadMacOSConfig(cfgPath); readErr != nil {
		if opts.ConfigExplicit {
			return cfgPath, true, fmt.Errorf("cannot upgrade without a valid macOS config at %s: %w", cfgPath, readErr)
		}
		return "", false, nil
	}
	if opts.SkipVerify || os.Geteuid() != 0 {
		return cfgPath, true, nil
	}
	report, verifyErr := macos.Verify(cfgPath)
	if verifyErr != nil {
		return cfgPath, true, fmt.Errorf("refusing to upgrade while macOS guard verification fails: %w", verifyErr)
	}
	if !report.Passed {
		return cfgPath, true, fmt.Errorf("refusing to upgrade while macOS guard verification fails (%s)", strings.Join(report.Issues, "; "))
	}
	return cfgPath, true, nil
}
