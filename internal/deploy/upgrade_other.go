//go:build !linux && !darwin

package deploy

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func withUpgradeLock(action func() error) error {
	return action()
}

func defaultUpgradeBackupDir(_ string) string {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	return filepath.Join(os.TempDir(), fmt.Sprintf("clatch-upgrade-%s", stamp))
}

func preUpgradeGuardCheck(_ UpgradeOptions) (string, bool, error) {
	return "", false, nil
}
