//go:build unix

package deploy

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"clatch-gateway/internal/system"
)

func checkUpgradePrivileges(targetPath string) error {
	if os.Geteuid() == 0 {
		return nil
	}
	// Allow non-root upgrade if the target binary is in a user-writable directory.
	dir := filepath.Dir(targetPath)
	if dir != "" && unix.Access(dir, unix.W_OK) == nil {
		return nil
	}
	return fmt.Errorf("upgrade requires root to replace %s: %w", targetPath, os.ErrPermission)
}

func checkTargetFreeSpace(dir string, requiredBytes uint64) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return nil
	}
	bavail := int64(st.Bavail)
	if bavail < 0 {
		bavail = 0
	}
	avail := uint64(bavail) * uint64(st.Bsize)
	if avail < requiredBytes {
		return fmt.Errorf("insufficient free space in %s: need %d MiB, available %d MiB",
			dir, (requiredBytes+1<<20-1)>>20, avail>>20)
	}
	return nil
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
