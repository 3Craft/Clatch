//go:build linux

package deploy

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func withUpgradeLock(action func() error) error {
	if os.Geteuid() != 0 {
		return action()
	}
	return system.WithLock(installLock, action)
}

func defaultUpgradeBackupDir(targetPath string) string {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	if _, err := os.Stat("/etc/openwrt_release"); err == nil || targetPath == "/usr/sbin/clatch" {
		return fmt.Sprintf("/tmp/clatch-upgrade-%s", stamp)
	}
	return fmt.Sprintf("/root/clatch-upgrade-%s", stamp)
}

func detectInstalledSystemBinary() (string, bool) {
	for _, candidate := range []string{"/usr/local/sbin/clatch", "/usr/sbin/clatch"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			if resolved, rErr := filepath.EvalSymlinks(candidate); rErr == nil {
				return resolved, true
			}
			return candidate, true
		}
	}
	return "", false
}

func preUpgradeGuardCheck(opts UpgradeOptions) (string, bool, error) {
	cfgPath, _, exists := policy.ResolveConfigPath(opts.ConfigPath, opts.ConfigExplicit)
	if !exists {
		if opts.ConfigExplicit {
			return "", false, fmt.Errorf("explicit gateway config not found at %s: %w", opts.ConfigPath, os.ErrNotExist)
		}
		return "", false, nil
	}
	if opts.SkipVerify || os.Geteuid() != 0 {
		return cfgPath, true, nil
	}
	cfg, err := policy.LoadConfig(cfgPath)
	if err != nil {
		return cfgPath, true, fmt.Errorf("cannot upgrade without a valid installed config at %s: %w", cfgPath, err)
	}
	if err := gateway.VerifyActivePolicy(cfg); err != nil {
		return cfgPath, true, fmt.Errorf("refusing to upgrade while live guard verification fails: %w", err)
	}
	return cfgPath, true, nil
}
