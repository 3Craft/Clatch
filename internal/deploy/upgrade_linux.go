//go:build linux

package deploy

import (
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func checkUpgradePrivileges(targetPath string) error {
	if os.Geteuid() == 0 {
		return nil
	}
	// Allow non-root upgrade if the target binary is in a user-writable directory.
	dir := targetPath[:strings.LastIndex(targetPath, "/")+1]
	if dir != "" && unix.Access(dir, unix.W_OK) == nil {
		return nil
	}
	return fmt.Errorf("upgrade requires root to replace %s", targetPath)
}

func withUpgradeLock(action func() error) error {
	if os.Geteuid() != 0 {
		return action()
	}
	return system.WithLock(installLock, action)
}

func defaultUpgradeBackupDir(targetPath string) string {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	if isOpenWrtHost() || targetPath == "/usr/sbin/clatch" {
		return fmt.Sprintf("/tmp/clatch-upgrade-%s", stamp)
	}
	return fmt.Sprintf("/root/clatch-upgrade-%s", stamp)
}

func isOpenWrtHost() bool {
	_, err := os.Stat("/etc/openwrt_release")
	return err == nil
}

func checkTargetFreeSpace(dir string, requiredBytes uint64) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return nil
	}
	avail := st.Bavail * uint64(st.Bsize)
	if avail < requiredBytes {
		return fmt.Errorf("insufficient free space in %s: need %d MiB, available %d MiB",
			dir, (requiredBytes+1<<20-1)>>20, avail>>20)
	}
	return nil
}

func preUpgradeGuardCheck(opts UpgradeOptions) (cfgPath string, hasGuard bool, err error) {
	cfgPath, isRouted, exists := resolveUpgradeConfigPath(opts.ConfigPath, opts.ConfigExplicit)
	if !exists {
		if opts.ConfigExplicit {
			return "", false, fmt.Errorf("explicit gateway config not found at %s", opts.ConfigPath)
		}
		return "", false, nil
	}
	if opts.SkipVerify || os.Geteuid() != 0 {
		return cfgPath, true, nil
	}
	if isRouted {
		report, statusErr := gateway.RoutedStatus(cfgPath)
		if statusErr != nil {
			return cfgPath, true, fmt.Errorf("refusing to upgrade while routed gateway config/status fails: %w", statusErr)
		}
		if report.State != "healthy" {
			return cfgPath, true, fmt.Errorf("refusing to upgrade while routed guard verification fails (%s)", strings.Join(report.Issues, "; "))
		}
		return cfgPath, true, nil
	}
	if _, err := policy.ReadConfig(cfgPath); err != nil {
		return cfgPath, true, fmt.Errorf("cannot upgrade without a valid installed config at %s: %w", cfgPath, err)
	}
	if _, err := gateway.Verify(cfgPath); err != nil {
		return cfgPath, true, fmt.Errorf("refusing to upgrade while live guard verification fails: %w", err)
	}
	return cfgPath, true, nil
}

func postUpgradeVerify(targetPath, cfgPath string, hasGuard, skipVerify bool) error {
	if hasGuard && !skipVerify && os.Geteuid() == 0 {
		if _, err := system.Command("", targetPath, "guard", "verify", "--config", cfgPath, "--json"); err != nil {
			return err
		}
		return nil
	}
	if _, err := system.Command("", targetPath, "version", "--json"); err != nil {
		return err
	}
	return nil
}
