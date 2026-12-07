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
	if _, err := policy.ReadMacOSConfig(cfgPath); err != nil {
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
		return cfgPath, true, fmt.Errorf("refusing to upgrade while macOS guard verification fails (%s)", strings.Join(report.Issues, "; "))
	}
	return cfgPath, true, nil
}
